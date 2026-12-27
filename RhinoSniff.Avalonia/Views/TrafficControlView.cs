using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Threading;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Avalonia.Views;

public sealed class TrafficControlView : UserControl
{
    private readonly ITrafficControlProvider _tc;
    private readonly SettingsService _settings;
    private readonly Func<AdapterInfo?> _getAdapter;
    private readonly ObservableCollection<TrafficRule> _rules = new();
    private readonly TextBlock _status = new() { Text = "Idle", FontSize = 11.5 };
    private readonly TextBlock _stats = new() { Text = "Processed: 0  Dropped: 0  Delayed: 0", FontSize = 11.5 };
    private readonly Button _toggleBtn = new() { Content = "Start Engine" };

    public TrafficControlView(ITrafficControlProvider tc, SettingsService settings, Func<AdapterInfo?> getAdapter)
    {
        _tc = tc;
        _settings = settings;
        _getAdapter = getAdapter;
        foreach (var r in settings.Current.TrafficRules) _rules.Add(r);
        _tc.StatusChanged += msg => Dispatcher.UIThread.Post(() => _status.Text = msg);
        _tc.StatsUpdated += s => Dispatcher.UIThread.Post(() =>
            _stats.Text = $"Processed: {s.Processed}  Dropped: {s.Dropped}  Delayed: {s.Delayed}  Reordered: {s.Reordered}  Throttled: {s.Throttled}  Dup: {s.Duplicated}");
        Margin = new Thickness(18, 16);
        Build();
    }

    private void SyncRules()
    {
        _settings.Current.TrafficRules = _rules.ToList();
        _settings.Save();
        if (_tc.IsRunning) _tc.UpdateRules(_rules.ToList());
    }

    private void Build()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,Auto,*,Auto") };
        root.Children.Add(UiFactory.PageHeader("Traffic Control", "Apply drop, lag, throttle, reorder, or duplicate rules using WinDivert (Windows) or netem (Linux)."));

        var nameBox = new TextBox { Watermark = "Rule name", Width = 135 };
        var modeBox = new ComboBox { ItemsSource = Enum.GetValues<TrafficTargetMode>(), SelectedIndex = 0, Width = 112 };
        var ipsBox = new TextBox { Watermark = "Target IPs (comma-sep)", Width = 155, IsEnabled = false };
        var presetBox = new ComboBox { ItemsSource = Enum.GetValues<FilterPreset>(), SelectedIndex = 0, Width = 128, IsEnabled = false };
        var portsBox = new TextBox { Watermark = "Ports (e.g. 3074,9000-9100)", Width = 155 };

        modeBox.SelectionChanged += (_, _) =>
        {
            var m = (TrafficTargetMode)(modeBox.SelectedItem ?? TrafficTargetMode.AllTraffic);
            ipsBox.IsEnabled = m == TrafficTargetMode.SpecificIPs;
            presetBox.IsEnabled = m == TrafficTargetMode.Filter;
        };

        var actionBox = new ComboBox { ItemsSource = Enum.GetValues<TrafficAction>(), SelectedIndex = 1, Width = 105 };
        var protoBox = new ComboBox { ItemsSource = Enum.GetValues<TrafficProtocol>(), SelectedIndex = 0, Width = 78 };
        var dirBox = new ComboBox { ItemsSource = Enum.GetValues<TrafficDirection>(), SelectedIndex = 0, Width = 92 };
        var delayBox = new TextBox { Watermark = "Delay ms", Text = "120", Width = 72 };
        var jitterBox = new TextBox { Watermark = "Jitter", Text = "0", Width = 62 };
        var chanceBox = new TextBox { Watermark = "Chance %", Text = "100", Width = 70 };
        var kbpsBox = new TextBox { Watermark = "kbps", Text = "256", Width = 68 };
        var burstCheck = new CheckBox { Content = "Burst", VerticalAlignment = VerticalAlignment.Center };
        var addBtn = new Button { Content = "+ Add Rule" };
        addBtn.Classes.Add("rs-primary");
        addBtn.Click += (_, _) =>
        {
            var mode = (TrafficTargetMode)(modeBox.SelectedItem ?? TrafficTargetMode.AllTraffic);
            var action = (TrafficAction)(actionBox.SelectedItem ?? TrafficAction.Lag);
            int.TryParse(delayBox.Text, out var delay);
            int.TryParse(jitterBox.Text, out var jitter);
            double.TryParse(chanceBox.Text, out var chance);
            int.TryParse(kbpsBox.Text, out var kbps);

            var targetIps = (ipsBox.Text ?? "")
                .Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .ToList();

            var ports = (portsBox.Text ?? "")
                .Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(PortEntry.TryParse)
                .Where(p => p != null)
                .Cast<PortEntry>()
                .ToList();

            var rule = new TrafficRule
            {
                Name = string.IsNullOrWhiteSpace(nameBox.Text) ? $"{action} Rule" : nameBox.Text.Trim(),
                TargetMode = mode,
                TargetIPs = targetIps,
                FilterPreset = (FilterPreset)(presetBox.SelectedItem ?? FilterPreset.None),
                Ports = ports,
                Protocol = (TrafficProtocol)(protoBox.SelectedItem ?? TrafficProtocol.Any),
                Direction = (TrafficDirection)(dirBox.SelectedItem ?? TrafficDirection.Both),
                Action = action,
                DelayMs = Math.Max(0, delay),
                JitterMs = Math.Max(0, jitter),
                ChancePercent = chance > 0 ? Math.Min(100, chance) : 100,
                ReorderPercent = chance > 0 ? (int)Math.Min(100, chance) : 50,
                DuplicatePercent = chance > 0 ? (int)Math.Min(100, chance) : 100,
                ThrottleKbps = kbps > 0 ? kbps : 128,
                BurstEnabled = burstCheck.IsChecked == true,
                Enabled = true
            };
            _rules.Add(rule);
            SyncRules();
            nameBox.Text = "";
        };

        var row1 = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var c in new Control[] { nameBox, modeBox, ipsBox, presetBox, portsBox })
        {
            c.Margin = new Thickness(0, 0, 8, 6);
            row1.Children.Add(c);
        }
        var row2 = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var c in new Control[] { actionBox, protoBox, dirBox, delayBox, jitterBox, chanceBox, kbpsBox, burstCheck, addBtn })
        {
            c.Margin = new Thickness(0, 0, 8, 6);
            row2.Children.Add(c);
        }

        var card = UiFactory.Card(new StackPanel { Spacing = 4, Children = { UiFactory.FieldLabel("Add Rule"), row1, row2 } }, new Thickness(12));
        card.Margin = new Thickness(0, 0, 0, 12);
        Grid.SetRow(card, 1);
        root.Children.Add(card);

        var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, Margin = new Thickness(0, 0, 0, 10) };
        _toggleBtn.Classes.Add("rs-primary");
        _toggleBtn.Click += async (_, _) => await ToggleAsync();
        bar.Children.Add(_toggleBtn);
        var clearBtn = new Button { Content = "Remove All" };
        clearBtn.Classes.Add("ghost");
        clearBtn.Click += (_, _) =>
        {
            _rules.Clear();
            SyncRules();
        };
        bar.Children.Add(clearBtn);
        _stats.VerticalAlignment = VerticalAlignment.Center;
        _stats.Foreground = UiFactory.Res("TextMuted", "#9CA3AF");
        bar.Children.Add(_stats);
        Grid.SetRow(bar, 2);
        root.Children.Add(bar);

        var grid = new DataGrid
        {
            AutoGenerateColumns = false,
            ItemsSource = _rules,
            BorderThickness = new Thickness(1),
            BorderBrush = UiFactory.Res("CardBorder", "#2A2A35")
        };
        grid.Columns.Add(new DataGridCheckBoxColumn { Header = "On", Binding = new global::Avalonia.Data.Binding("Enabled"), Width = new DataGridLength(58) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Name", Binding = new global::Avalonia.Data.Binding("Name"), Width = new DataGridLength(150), IsReadOnly = true });
        grid.Columns.Add(new DataGridTextColumn { Header = "Target", Binding = new global::Avalonia.Data.Binding("TargetDisplay"), Width = new DataGridLength(135), IsReadOnly = true });
        grid.Columns.Add(new DataGridTextColumn { Header = "Ports", Binding = new global::Avalonia.Data.Binding("PortsDisplay"), Width = new DataGridLength(110), IsReadOnly = true });
        grid.Columns.Add(new DataGridTextColumn { Header = "Proto", Binding = new global::Avalonia.Data.Binding("Protocol"), Width = new DataGridLength(72), IsReadOnly = true });
        grid.Columns.Add(new DataGridTextColumn { Header = "Dir", Binding = new global::Avalonia.Data.Binding("Direction"), Width = new DataGridLength(85), IsReadOnly = true });
        grid.Columns.Add(new DataGridTextColumn { Header = "Summary", Binding = new global::Avalonia.Data.Binding("Summary"), Width = new DataGridLength(1, DataGridLengthUnitType.Star), IsReadOnly = true });

        grid.CellEditEnded += (_, _) => SyncRules();
        var menu = new ContextMenu();
        var toggleItem = new MenuItem { Header = "Toggle Enabled" };
        toggleItem.Click += (_, _) =>
        {
            if (grid.SelectedItem is TrafficRule r)
            {
                r.Enabled = !r.Enabled;
                var idx = _rules.IndexOf(r);
                if (idx >= 0) { _rules.RemoveAt(idx); _rules.Insert(idx, r); }
                SyncRules();
            }
        };
        var delItem = new MenuItem { Header = "Delete Rule" };
        delItem.Click += (_, _) =>
        {
            if (grid.SelectedItem is TrafficRule r)
            {
                _rules.Remove(r);
                SyncRules();
            }
        };
        menu.Items.Add(toggleItem);
        menu.Items.Add(delItem);
        grid.ContextMenu = menu;

        Grid.SetRow(grid, 3);
        root.Children.Add(grid);

        _status.Margin = new Thickness(0, 10, 0, 0);
        _status.Foreground = UiFactory.Res("TextMuted", "#9CA3AF");
        Grid.SetRow(_status, 4);
        root.Children.Add(_status);
        Content = root;
    }

    private async Task ToggleAsync()
    {
        if (_tc.IsRunning)
        {
            await _tc.StopAsync();
            _toggleBtn.Content = "Start Engine";
            _toggleBtn.Classes.Clear();
            _toggleBtn.Classes.Add("rs-primary");
            return;
        }
        var adapter = _getAdapter();
        if (adapter == null) { _status.Text = "Select an adapter first."; return; }
        SyncRules();
        var ok = await _tc.StartAsync(adapter, _rules.ToList());
        if (ok)
        {
            _toggleBtn.Content = "Stop Engine";
            _toggleBtn.Classes.Clear();
            _toggleBtn.Classes.Add("rs-danger");
        }
    }
}
