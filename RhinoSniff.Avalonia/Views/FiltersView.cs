using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Avalonia.Views;

public sealed class FiltersView : UserControl
{
    private readonly SettingsService _settings;
    private readonly Action _onChanged;
    private readonly ContentControl _body = new();
    private string _tab = "packet";
    private string _search = "";

    public FiltersView(SettingsService settings, Action onChanged)
    {
        _settings = settings;
        _onChanged = onChanged;
        Margin = new Thickness(18, 16);
        Rebuild();
    }

    public void SelectTab(string tab)
    {
        _tab = tab;
        Rebuild();
    }

    private void Rebuild()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*") };
        root.Children.Add(UiFactory.PageHeader("Filters", "Highlight or discard game presets, custom port rules, ISPs, and target devices."));

        var tabs = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            Margin = new Thickness(0, 0, 0, 12)
        };
        tabs.Children.Add(UiFactory.PillButton("Packet Filters", _tab == "packet", () => SelectTab("packet")));
        tabs.Children.Add(UiFactory.PillButton("ISP Filters", _tab == "isp", () => SelectTab("isp")));
        tabs.Children.Add(UiFactory.PillButton("Device Filters", _tab == "device", () => SelectTab("device")));
        Grid.SetRow(tabs, 1);
        root.Children.Add(tabs);

        _body.Content = _tab switch
        {
            "isp" => BuildIspTab(),
            "device" => BuildDeviceTab(),
            _ => BuildPacketTab()
        };
        Grid.SetRow(_body, 2);
        root.Children.Add(_body);

        Content = root;
    }

    private Control BuildPacketTab()
    {
        var grid = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*") };

        var searchRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto"), Margin = new Thickness(0, 0, 0, 10) };
        var searchBox = new TextBox { Watermark = "Search 30+ presets (Fortnite, PSN Party, Valorant, Discord...)", Text = _search };
        var cardsWrap = new WrapPanel { Orientation = Orientation.Horizontal };
        searchBox.TextChanged += (_, _) =>
        {
            _search = searchBox.Text ?? "";
            PopulateCards(cardsWrap);
        };
        searchRow.Children.Add(searchBox);

        var clearAll = new Button { Content = "Clear Active", Margin = new Thickness(8, 0, 0, 0) };
        clearAll.Classes.Add("ghost");
        clearAll.Click += (_, _) =>
        {
            _settings.Current.ActiveGameFilters.Clear();
            _settings.Save();
            _onChanged();
            PopulateCards(cardsWrap);
        };
        Grid.SetColumn(clearAll, 1);
        searchRow.Children.Add(clearAll);

        var activeCount = new TextBlock
        {
            Text = $"{_settings.Current.ActiveGameFilters.Count} active",
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 0, 0),
            Foreground = UiFactory.Res("AccentBrush", "#00BFA5"),
            FontWeight = FontWeight.SemiBold,
            FontSize = 11.5
        };
        Grid.SetColumn(activeCount, 2);
        searchRow.Children.Add(activeCount);
        grid.Children.Add(searchRow);

        var customRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 0, 0, 12) };
        var cfName = new TextBox { Watermark = "Custom name", Width = 140 };
        var cfMin = new TextBox { Watermark = "Min port", Width = 82 };
        var cfMax = new TextBox { Watermark = "Max port", Width = 82 };
        var addCf = new Button { Content = "+ Add Range" };
        addCf.Classes.Add("rs-primary");
        addCf.Click += (_, _) =>
        {
            if (ushort.TryParse(cfMin.Text, out var lo) && ushort.TryParse(cfMax.Text, out var hi) && lo <= hi)
            {
                _settings.Current.CustomFilters.Add(new CustomFilter
                {
                    Name = string.IsNullOrWhiteSpace(cfName.Text) ? $"Ports {lo}-{hi}" : cfName.Text.Trim(),
                    MinPort = lo,
                    MaxPort = hi
                });
                if (!_settings.Current.ActiveGameFilters.Contains(FilterPreset.Custom))
                    _settings.Current.ActiveGameFilters.Add(FilterPreset.Custom);
                _settings.Save();
                _onChanged();
                cfName.Text = cfMin.Text = cfMax.Text = "";
                Rebuild();
            }
        };
        customRow.Children.Add(cfName);
        customRow.Children.Add(cfMin);
        customRow.Children.Add(cfMax);
        customRow.Children.Add(addCf);
        foreach (var cf in _settings.Current.CustomFilters.ToList())
        {
            var chip = new Button
            {
                Content = $"{cf.Name} ({cf.MinPort}-{cf.MaxPort})  ×",
                Padding = new Thickness(8, 3),
                FontSize = 10.5
            };
            chip.Classes.Add("ghost");
            chip.Click += (_, _) =>
            {
                _settings.Current.CustomFilters.Remove(cf);
                _settings.Save();
                _onChanged();
                Rebuild();
            };
            customRow.Children.Add(chip);
        }
        Grid.SetRow(customRow, 1);
        grid.Children.Add(customRow);

        PopulateCards(cardsWrap);
        var scroller = new ScrollViewer { Content = cardsWrap };
        Grid.SetRow(scroller, 2);
        grid.Children.Add(scroller);
        return grid;
    }

    private void PopulateCards(WrapPanel wrap)
    {
        wrap.Children.Clear();
        var q = _search.Trim();
        foreach (var meta in FilterRegistry.All())
        {
            if (!string.IsNullOrEmpty(q) &&
                !meta.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) &&
                !meta.Description.Contains(q, StringComparison.OrdinalIgnoreCase))
                continue;

            var active = _settings.Current.ActiveGameFilters.Contains(meta.Preset);
            var action = _settings.Current.FilterActions.TryGetValue(meta.Preset, out var a) ? a : FilterAction.Highlight;

            Color accentColor;
            try { accentColor = Color.Parse(meta.AccentHexB); } catch { accentColor = Color.Parse("#00BFA5"); }

            var inner = new StackPanel { Spacing = 6 };
            inner.Children.Add(new Border
            {
                Height = 3,
                CornerRadius = new CornerRadius(2),
                Background = new SolidColorBrush(accentColor),
                Margin = new Thickness(0, 0, 0, 2)
            });

            var top = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
            top.Children.Add(new TextBlock
            {
                Text = meta.DisplayName,
                FontWeight = FontWeight.SemiBold,
                FontSize = 12.5,
                Foreground = UiFactory.Res("TextPrimary", "#FFFFFF")
            });
            var badge = new Border
            {
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(5, 1),
                Background = new SolidColorBrush(Color.FromArgb(40, accentColor.R, accentColor.G, accentColor.B)),
                Child = new TextBlock { Text = meta.Category.ToString(), FontSize = 9.5, Foreground = new SolidColorBrush(accentColor) }
            };
            Grid.SetColumn(badge, 1);
            top.Children.Add(badge);
            inner.Children.Add(top);

            inner.Children.Add(new TextBlock
            {
                Text = meta.Description,
                FontSize = 10.5,
                Foreground = UiFactory.Res("TextMuted", "#9CA3AF"),
                TextWrapping = TextWrapping.Wrap,
                MaxLines = 2,
                MinHeight = 28
            });

            var actionsRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Margin = new Thickness(0, 4, 0, 0) };
            var toggleBtn = new Button
            {
                Content = active ? "Active" : "Enable",
                Padding = new Thickness(9, 4),
                FontSize = 11
            };
            toggleBtn.Classes.Add(active ? "rs-primary" : "ghost");
            toggleBtn.Click += (_, _) =>
            {
                if (_settings.Current.ActiveGameFilters.Contains(meta.Preset))
                    _settings.Current.ActiveGameFilters.Remove(meta.Preset);
                else
                    _settings.Current.ActiveGameFilters.Add(meta.Preset);
                _settings.Save();
                _onChanged();
                Rebuild();
            };

            var modeBtn = new Button
            {
                Content = action == FilterAction.Discard ? "Discard" : "Highlight",
                Padding = new Thickness(8, 4),
                FontSize = 10.5
            };
            modeBtn.Classes.Add("ghost");
            modeBtn.Click += (_, _) =>
            {
                _settings.Current.FilterActions[meta.Preset] = action == FilterAction.Discard ? FilterAction.Highlight : FilterAction.Discard;
                _settings.Save();
                _onChanged();
                PopulateCards(wrap);
            };

            actionsRow.Children.Add(toggleBtn);
            actionsRow.Children.Add(modeBtn);
            inner.Children.Add(actionsRow);

            var card = new Border
            {
                Width = 232,
                Margin = new Thickness(0, 0, 10, 10),
                Padding = new Thickness(12, 10),
                CornerRadius = new CornerRadius(7),
                BorderThickness = new Thickness(active ? 1.5 : 1),
                Background = UiFactory.Res("CardBg", "#151520"),
                BorderBrush = active ? UiFactory.Res("AccentBrush", "#00BFA5") : UiFactory.Res("CardBorder", "#2A2A35"),
                Child = inner
            };
            wrap.Children.Add(card);
        }
    }

    private Control BuildIspTab()
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 640, HorizontalAlignment = HorizontalAlignment.Left };
        var behaviorRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        behaviorRow.Children.Add(new TextBlock { Text = "Behavior:", VerticalAlignment = VerticalAlignment.Center, Foreground = UiFactory.Res("TextSecondary", "#D1D5DB") });
        behaviorRow.Children.Add(UiFactory.PillButton("Hide Rows", _settings.Current.IspFilterBehavior == IspFilterBehavior.Hide, () =>
        {
            _settings.Current.IspFilterBehavior = IspFilterBehavior.Hide;
            _settings.Save(); _onChanged(); Rebuild();
        }));
        behaviorRow.Children.Add(UiFactory.PillButton("Dim Rows", _settings.Current.IspFilterBehavior == IspFilterBehavior.Dim, () =>
        {
            _settings.Current.IspFilterBehavior = IspFilterBehavior.Dim;
            _settings.Save(); _onChanged(); Rebuild();
        }));
        panel.Children.Add(behaviorRow);

        var addRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var input = new TextBox { Watermark = "ISP substring (e.g. Cloudflare, Amazon, Akamai)", Width = 320 };
        var addBtn = new Button { Content = "+ Add ISP" };
        addBtn.Classes.Add("rs-primary");
        addBtn.Click += (_, _) =>
        {
            var val = input.Text?.Trim();
            if (!string.IsNullOrEmpty(val) && !_settings.Current.HiddenIsps.Contains(val, StringComparer.OrdinalIgnoreCase))
            {
                _settings.Current.HiddenIsps.Add(val);
                _settings.Save(); _onChanged(); Rebuild();
            }
        };
        addRow.Children.Add(input);
        addRow.Children.Add(addBtn);
        panel.Children.Add(addRow);

        var list = new StackPanel { Spacing = 6 };
        foreach (var isp in _settings.Current.HiddenIsps.ToList())
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
            row.Children.Add(new TextBlock { Text = isp, VerticalAlignment = VerticalAlignment.Center });
            var del = new Button { Content = "Remove", Padding = new Thickness(8, 3), FontSize = 11 };
            del.Classes.Add("ghost");
            del.Click += (_, _) => { _settings.Current.HiddenIsps.Remove(isp); _settings.Save(); _onChanged(); Rebuild(); };
            Grid.SetColumn(del, 1);
            row.Children.Add(del);
            list.Children.Add(UiFactory.Card(row, new Thickness(12, 8)));
        }
        if (_settings.Current.HiddenIsps.Count == 0)
            list.Children.Add(new TextBlock { Text = "No ISP filters configured.", Foreground = UiFactory.Res("TextFaint", "#6B7280") });

        panel.Children.Add(list);
        return new ScrollViewer { Content = panel };
    }

    private Control BuildDeviceTab()
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 640, HorizontalAlignment = HorizontalAlignment.Left };
        var addRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var input = new TextBox { Watermark = "Device/Console local IP (e.g. 192.168.1.50)", Width = 320 };
        var addBtn = new Button { Content = "+ Add Device IP" };
        addBtn.Classes.Add("rs-primary");
        addBtn.Click += (_, _) =>
        {
            var val = input.Text?.Trim();
            if (!string.IsNullOrEmpty(val) && !_settings.Current.DeviceFilterIps.Contains(val, StringComparer.OrdinalIgnoreCase))
            {
                _settings.Current.DeviceFilterIps.Add(val);
                _settings.Save(); _onChanged(); Rebuild();
            }
        };
        addRow.Children.Add(input);
        addRow.Children.Add(addBtn);
        panel.Children.Add(addRow);

        var list = new StackPanel { Spacing = 6 };
        foreach (var ip in _settings.Current.DeviceFilterIps.ToList())
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
            row.Children.Add(new TextBlock { Text = ip, VerticalAlignment = VerticalAlignment.Center });
            var del = new Button { Content = "Remove", Padding = new Thickness(8, 3), FontSize = 11 };
            del.Classes.Add("ghost");
            del.Click += (_, _) => { _settings.Current.DeviceFilterIps.Remove(ip); _settings.Save(); _onChanged(); Rebuild(); };
            Grid.SetColumn(del, 1);
            row.Children.Add(del);
            list.Children.Add(UiFactory.Card(row, new Thickness(12, 8)));
        }
        if (_settings.Current.DeviceFilterIps.Count == 0)
            list.Children.Add(new TextBlock { Text = "All devices included. Add IPs to focus capture on specific consoles/hosts.", Foreground = UiFactory.Res("TextFaint", "#6B7280") });

        panel.Children.Add(list);
        return new ScrollViewer { Content = panel };
    }
}
