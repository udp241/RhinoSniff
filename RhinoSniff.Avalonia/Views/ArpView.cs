using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Threading;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Avalonia.Views;

public sealed class ArpView : UserControl
{
    private readonly IArpSpoofProvider _arp;
    private readonly Func<AdapterInfo?> _getAdapter;
    private readonly ObservableCollection<ArpTarget> _targets = new();
    private readonly TextBox _gwIp = new() { Watermark = "Gateway IP" };
    private readonly TextBox _gwMac = new() { Watermark = "Gateway MAC" };
    private readonly TextBlock _status = new() { Text = "Idle", FontSize = 11.5 };
    private readonly CheckBox _nullRoute = new() { Content = "Null Route (drop target traffic)" };
    private readonly Button _toggleBtn = new() { Content = "Start ARP" };
    private ArpGatewayInfo _gateway = new();

    public ArpView(IArpSpoofProvider arp, Func<AdapterInfo?> getAdapter)
    {
        _arp = arp;
        _getAdapter = getAdapter;
        _arp.StatusChanged += msg => Dispatcher.UIThread.Post(() => _status.Text = msg);
        Margin = new Thickness(18, 16);
        Build();
        _ = LoadGatewayAsync();
    }

    private void Build()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,Auto,*,Auto") };
        root.Children.Add(UiFactory.PageHeader("ARP Spoofing", "Detect gateway and LAN neighbors, then manage ARP redirection behind the platform provider."));

        var gwGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*,Auto,Auto") };
        _gwIp.Margin = new Thickness(0, 0, 8, 0); gwGrid.Children.Add(_gwIp);
        _gwMac.Margin = new Thickness(0, 0, 8, 0); Grid.SetColumn(_gwMac, 1);
        gwGrid.Children.Add(_gwMac);

        var scanBtn = new Button { Content = "Scan ARP Table", Margin = new Thickness(0, 0, 8, 0) };
        scanBtn.Classes.Add("ghost");
        scanBtn.Click += async (_, _) => await ScanAsync(false);
        Grid.SetColumn(scanBtn, 2);
        gwGrid.Children.Add(scanBtn);

        var deepBtn = new Button { Content = "Deep Sweep" };
        deepBtn.Classes.Add("ghost");
        deepBtn.Click += async (_, _) => await ScanAsync(true);
        Grid.SetColumn(deepBtn, 3);
        gwGrid.Children.Add(deepBtn);

        var gwCard = UiFactory.Card(new StackPanel
        {
            Spacing = 6,
            Children = { UiFactory.FieldLabel("Gateway"), gwGrid }
        }, new Thickness(12));
        gwCard.Margin = new Thickness(0, 0, 0, 12);
        Grid.SetRow(gwCard, 1);
        root.Children.Add(gwCard);

        var opts = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 14, Margin = new Thickness(0, 0, 0, 10) };
        var selectAll = new Button { Content = "Select All" };
        selectAll.Classes.Add("ghost");
        selectAll.Click += (_, _) => { foreach (var t in _targets) t.Selected = true; };
        var clearSel = new Button { Content = "Clear" };
        clearSel.Classes.Add("ghost");
        clearSel.Click += (_, _) => { foreach (var t in _targets) t.Selected = false; };
        opts.Children.Add(_nullRoute);
        opts.Children.Add(selectAll);
        opts.Children.Add(clearSel);
        _toggleBtn.Classes.Add("rs-primary");
        _toggleBtn.Click += async (_, _) => await ToggleAsync();
        opts.Children.Add(_toggleBtn);
        Grid.SetRow(opts, 2);
        root.Children.Add(opts);

        var grid = new DataGrid
        {
            AutoGenerateColumns = false,
            IsReadOnly = false,
            ItemsSource = _targets,
            BorderThickness = new Thickness(1),
            BorderBrush = UiFactory.Res("CardBorder", "#2A2A35")
        };
        grid.Columns.Add(new DataGridCheckBoxColumn { Header = "Use", Binding = new global::Avalonia.Data.Binding("Selected"), Width = new DataGridLength(64) });
        grid.Columns.Add(new DataGridTextColumn { Header = "IP Address", Binding = new global::Avalonia.Data.Binding("Ip"), Width = new DataGridLength(160), IsReadOnly = true });
        grid.Columns.Add(new DataGridTextColumn { Header = "MAC Address", Binding = new global::Avalonia.Data.Binding("Mac"), Width = new DataGridLength(180), IsReadOnly = true });
        grid.Columns.Add(new DataGridTextColumn { Header = "State", Binding = new global::Avalonia.Data.Binding("State"), Width = new DataGridLength(1, DataGridLengthUnitType.Star), IsReadOnly = true });
        Grid.SetRow(grid, 3);
        root.Children.Add(grid);

        _status.Margin = new Thickness(0, 10, 0, 0);
        _status.Foreground = UiFactory.Res("TextMuted", "#9CA3AF");
        Grid.SetRow(_status, 4);
        root.Children.Add(_status);

        Content = root;
    }

    public void RefreshGateway() => _ = LoadGatewayAsync();

    private async Task LoadGatewayAsync()
    {
        var adapter = _getAdapter();
        if (adapter == null) return;
        _gateway = await _arp.GetGatewayAsync(adapter);
        Dispatcher.UIThread.Post(() =>
        {
            _gwIp.Text = _gateway.GatewayIp ?? "";
            _gwMac.Text = _gateway.GatewayMac ?? "";
        });
    }

    private async Task ScanAsync(bool deep)
    {
        var adapter = _getAdapter();
        if (adapter == null) { _status.Text = "Select an adapter first."; return; }
        _status.Text = deep ? "Ping sweeping subnet..." : "Reading ARP table...";
        var found = await _arp.ScanNeighborsAsync(adapter, deep);
        Dispatcher.UIThread.Post(() =>
        {
            _targets.Clear();
            foreach (var t in found) _targets.Add(t);
            _status.Text = $"Found {found.Count} neighbor(s) on {adapter.Name}.";
        });
    }

    private async Task ToggleAsync()
    {
        if (_arp.IsRunning)
        {
            _arp.Stop();
            _toggleBtn.Content = "Start ARP";
            _toggleBtn.Classes.Clear();
            _toggleBtn.Classes.Add("rs-primary");
            return;
        }
        var adapter = _getAdapter();
        if (adapter == null) { _status.Text = "Select an adapter first."; return; }
        _gateway.GatewayIp = _gwIp.Text?.Trim();
        _gateway.GatewayMac = _gwMac.Text?.Trim();
        var selected = _targets.Where(t => t.Selected).ToList();
        var ok = await _arp.StartAsync(adapter, _gateway, selected, _nullRoute.IsChecked == true);
        if (ok)
        {
            _toggleBtn.Content = "Stop ARP";
            _toggleBtn.Classes.Clear();
            _toggleBtn.Classes.Add("rs-danger");
        }
    }
}
