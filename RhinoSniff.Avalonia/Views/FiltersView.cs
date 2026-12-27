using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Avalonia.Views;

public sealed class FiltersView : UserControl
{
    private static readonly string[] IspPresets = { "Amazon", "Cloudflare", "Akamai", "Google", "Microsoft", "Fastly", "DigitalOcean", "OVH" };

    private readonly SettingsService _settings;
    private readonly Action _onChanged;
    private string _tab = "packet";
    private string _packetSubTab = "community";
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

        Control body = _tab switch
        {
            "isp" => BuildIspTab(),
            "device" => BuildDeviceTab(),
            _ => BuildPacketTab()
        };
        Grid.SetRow(body, 2);
        root.Children.Add(body);
        Content = root;
    }

    private Control BuildPacketTab()
    {
        var grid = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*") };

        var activeCustom = _settings.Current.UserFilters.Count(f => f.IsActive);
        var activePresets = _settings.Current.ActiveGameFilters.Count;
        var totalActive = activeCustom + activePresets;

        var topBar = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), Margin = new Thickness(0, 0, 0, 10) };
        var subTabs = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        subTabs.Children.Add(UiFactory.PillButton($"Active ({totalActive})", _packetSubTab == "active", () => { _packetSubTab = "active"; Rebuild(); }));
        subTabs.Children.Add(UiFactory.PillButton($"My Filters ({_settings.Current.UserFilters.Count})", _packetSubTab == "mine", () => { _packetSubTab = "mine"; Rebuild(); }));
        subTabs.Children.Add(UiFactory.PillButton($"Community Filters ({FilterRegistry.All().Count()})", _packetSubTab == "community", () => { _packetSubTab = "community"; Rebuild(); }));
        topBar.Children.Add(subTabs);

        var summary = new TextBlock
        {
            Text = $"{totalActive} active ({activeCustom} custom + {activePresets} presets)",
            VerticalAlignment = VerticalAlignment.Center,
            Foreground = UiFactory.Res("AccentBrush", "#00BFA5"),
            FontWeight = FontWeight.SemiBold,
            FontSize = 11.5
        };
        Grid.SetColumn(summary, 2);
        topBar.Children.Add(summary);
        grid.Children.Add(topBar);

        var searchRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), Margin = new Thickness(0, 0, 0, 10) };
        var searchBox = new TextBox { Watermark = "Search 30+ presets (Fortnite, PSN Party, Valorant, Discord...)", Text = _search };
        var clearAll = new Button { Content = "Clear Active", Margin = new Thickness(8, 0, 0, 0) };
        clearAll.Classes.Add("ghost");
        clearAll.Click += (_, _) =>
        {
            _settings.Current.ActiveGameFilters.Clear();
            foreach (var f in _settings.Current.UserFilters) f.IsActive = false;
            _settings.Save();
            _onChanged();
            Rebuild();
        };
        searchRow.Children.Add(searchBox);
        Grid.SetColumn(clearAll, 1);
        searchRow.Children.Add(clearAll);
        Grid.SetRow(searchRow, 1);
        grid.Children.Add(searchRow);

        var bodyStack = new StackPanel { Spacing = 12, Margin = new Thickness(0, 0, 8, 16) };

        if (_packetSubTab == "active")
        {
            bodyStack.Children.Add(BuildActiveSummary(totalActive));
        }
        else if (_packetSubTab == "mine")
        {
            bodyStack.Children.Add(BuildMyFiltersSection());
        }
        else
        {
            bodyStack.Children.Add(BuildPortBlacklistAndMiscRow());
            bodyStack.Children.Add(BuildCustomRangesCard());

            var cardsWrap = new WrapPanel { Orientation = Orientation.Horizontal };
            PopulateCards(cardsWrap);
            searchBox.TextChanged += (_, _) =>
            {
                _search = searchBox.Text ?? "";
                PopulateCards(cardsWrap);
            };
            bodyStack.Children.Add(cardsWrap);
        }

        if (_packetSubTab != "community")
            searchRow.IsVisible = false;

        var scroller = new ScrollViewer { Content = bodyStack };
        Grid.SetRow(scroller, 2);
        grid.Children.Add(scroller);
        return grid;
    }

    private Control BuildActiveSummary(int totalActive)
    {
        var stack = new StackPanel { Spacing = 8 };
        if (totalActive == 0)
        {
            stack.Children.Add(UiFactory.Card(new TextBlock
            {
                Text = "No active filters. Enable filters from My Filters or Community Filters.",
                Foreground = UiFactory.Res("TextFaint", "#6B7280"),
                FontSize = 12
            }, new Thickness(16)));
            return stack;
        }

        foreach (var preset in _settings.Current.ActiveGameFilters.ToList())
        {
            var meta = FilterRegistry.Get(preset);
            var action = _settings.Current.FilterActions.TryGetValue(preset, out var a) ? a : FilterAction.Highlight;
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto") };
            row.Children.Add(new StackPanel
            {
                Spacing = 2,
                Children =
                {
                    new TextBlock { Text = meta.DisplayName, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") },
                    new TextBlock { Text = meta.Description, FontSize = 11, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") }
                }
            });
            var modeBtn = new Button { Content = action == FilterAction.Discard ? "Discard" : "Highlight", Margin = new Thickness(8, 0, 6, 0), Padding = new Thickness(8, 4), FontSize = 11 };
            modeBtn.Classes.Add("ghost");
            modeBtn.Click += (_, _) =>
            {
                _settings.Current.FilterActions[preset] = action == FilterAction.Discard ? FilterAction.Highlight : FilterAction.Discard;
                _settings.Save();
                _onChanged();
                Rebuild();
            };
            Grid.SetColumn(modeBtn, 1);
            row.Children.Add(modeBtn);

            var offBtn = new Button { Content = "Disable", Padding = new Thickness(8, 4), FontSize = 11 };
            offBtn.Classes.Add("ghost");
            offBtn.Click += (_, _) =>
            {
                _settings.Current.ActiveGameFilters.Remove(preset);
                _settings.Save();
                _onChanged();
                Rebuild();
            };
            Grid.SetColumn(offBtn, 2);
            row.Children.Add(offBtn);
            stack.Children.Add(UiFactory.Card(row, new Thickness(12, 10)));
        }

        foreach (var uf in _settings.Current.UserFilters.Where(f => f.IsActive).ToList())
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
            row.Children.Add(new StackPanel
            {
                Spacing = 2,
                Children =
                {
                    new TextBlock { Text = $"{uf.Name} ({uf.Protocol}, {uf.Action})", FontWeight = FontWeight.SemiBold },
                    new TextBlock { Text = $"Ports {uf.PortStart}-{uf.PortEnd} | Len {uf.LenMin}-{uf.LenMax} | CIDRs: {uf.IpCidrs.Count} | Hex: {uf.BytesPatternsHex.Count}", FontSize = 11, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") }
                }
            });
            var offBtn = new Button { Content = "Disable", Padding = new Thickness(8, 4), FontSize = 11 };
            offBtn.Classes.Add("ghost");
            offBtn.Click += (_, _) =>
            {
                uf.IsActive = false;
                _settings.Save();
                _onChanged();
                Rebuild();
            };
            Grid.SetColumn(offBtn, 1);
            row.Children.Add(offBtn);
            stack.Children.Add(UiFactory.Card(row, new Thickness(12, 10)));
        }
        return stack;
    }

    private Control BuildPortBlacklistAndMiscRow()
    {
        var twoCol = new Grid { ColumnDefinitions = new ColumnDefinitions("*,12,*") };

        var portStack = new StackPanel { Spacing = 8 };
        portStack.Children.Add(new TextBlock { Text = "Port Blacklist", FontSize = 13, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") });
        portStack.Children.Add(new TextBlock
        {
            Text = "Destination/source ports to block (e.g. 80, 443, 53). Invert switches to whitelist mode.",
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
            Foreground = UiFactory.Res("TextMuted", "#9CA3AF")
        });

        var addPortRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var portInput = new TextBox { Watermark = "Port (e.g. 443)", Width = 140 };
        var addPortBtn = new Button { Content = "Add" };
        addPortBtn.Classes.Add("rs-primary");
        addPortBtn.Click += (_, _) =>
        {
            if (ushort.TryParse(portInput.Text?.Trim(), out var port) && port > 0 && !_settings.Current.Ports.Contains(port))
            {
                _settings.Current.Ports.Add(port);
                _settings.Save();
                _onChanged();
                Rebuild();
            }
        };
        addPortRow.Children.Add(portInput);
        addPortRow.Children.Add(addPortBtn);
        portStack.Children.Add(addPortRow);

        var portChips = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var p in _settings.Current.Ports.OrderBy(x => x).ToList())
        {
            var chip = new Button { Content = $"{p}  ×", Margin = new Thickness(0, 0, 6, 6), Padding = new Thickness(8, 3), FontSize = 11 };
            chip.Classes.Add("ghost");
            chip.Click += (_, _) =>
            {
                _settings.Current.Ports.Remove(p);
                _settings.Save();
                _onChanged();
                Rebuild();
            };
            portChips.Children.Add(chip);
        }
        if (_settings.Current.Ports.Count == 0) portStack.Children.Add(new TextBlock { Text = "No blocked ports added.", FontSize = 11, Foreground = UiFactory.Res("TextFaint", "#6B7280") }); else portStack.Children.Add(portChips);

        var invertChk = new CheckBox { Content = "Invert filter (whitelist mode)", IsChecked = _settings.Current.PortsInverse };
        invertChk.IsCheckedChanged += (_, _) =>
        {
            _settings.Current.PortsInverse = invertChk.IsChecked == true;
            _settings.Save();
            _onChanged();
        };
        portStack.Children.Add(invertChk);
        twoCol.Children.Add(UiFactory.Card(portStack, new Thickness(14)));

        var miscStack = new StackPanel { Spacing = 8 };
        miscStack.Children.Add(new TextBlock { Text = "Packet Types & Misc", FontSize = 13, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") });
        miscStack.Children.Add(new TextBlock
        {
            Text = "Which IP protocols to capture, plus grid display behavior.",
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
            Foreground = UiFactory.Res("TextMuted", "#9CA3AF")
        });

        var udpChk = new CheckBox { Content = "Show UDP Packets", IsChecked = _settings.Current.ShowUdpPackets };
        udpChk.IsCheckedChanged += (_, _) => { _settings.Current.ShowUdpPackets = udpChk.IsChecked == true; _settings.Save(); _onChanged(); };
        var tcpChk = new CheckBox { Content = "Show TCP Packets", IsChecked = _settings.Current.ShowTcpPackets };
        tcpChk.IsCheckedChanged += (_, _) => { _settings.Current.ShowTcpPackets = tcpChk.IsChecked == true; _settings.Save(); _onChanged(); };
        var allTabChk = new CheckBox { Content = "Show All Traffic tab", IsChecked = _settings.Current.ShowOtherInfoTab };
        allTabChk.IsCheckedChanged += (_, _) => { _settings.Current.ShowOtherInfoTab = allTabChk.IsChecked == true; _settings.Save(); _onChanged(); };
        var autoRmChk = new CheckBox { Content = "Auto-remove inactive IPs (30s idle)", IsChecked = _settings.Current.AutoRemoveInactive };
        autoRmChk.IsCheckedChanged += (_, _) => { _settings.Current.AutoRemoveInactive = autoRmChk.IsChecked == true; _settings.Save(); _onChanged(); };

        miscStack.Children.Add(udpChk);
        miscStack.Children.Add(tcpChk);
        miscStack.Children.Add(allTabChk);
        miscStack.Children.Add(autoRmChk);
        var miscCard = UiFactory.Card(miscStack, new Thickness(14));
        Grid.SetColumn(miscCard, 2);
        twoCol.Children.Add(miscCard);

        return twoCol;
    }

    private Control BuildCustomRangesCard()
    {
        var stack = new StackPanel { Spacing = 8 };
        stack.Children.Add(new TextBlock { Text = "Custom Port Ranges", FontSize = 13, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") });

        var row = new WrapPanel { Orientation = Orientation.Horizontal };
        var cfName = new TextBox { Watermark = "Filter name (e.g. My Game)", Width = 175, Margin = new Thickness(0, 0, 8, 6) };
        var cfMin = new TextBox { Watermark = "Min port", Width = 86, Margin = new Thickness(0, 0, 8, 6) };
        var cfMax = new TextBox { Watermark = "Max port", Width = 86, Margin = new Thickness(0, 0, 8, 6) };
        var udpOnly = new CheckBox { Content = "UDP only", IsChecked = true, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 6) };
        var addCf = new Button { Content = "Add Range", Margin = new Thickness(0, 0, 0, 6) };
        addCf.Classes.Add("rs-primary");
        addCf.Click += (_, _) =>
        {
            if (ushort.TryParse(cfMin.Text, out var lo) && ushort.TryParse(cfMax.Text, out var hi) && lo <= hi)
            {
                _settings.Current.CustomFilters.Add(new CustomFilter
                {
                    Name = string.IsNullOrWhiteSpace(cfName.Text) ? $"Ports {lo}-{hi}" : cfName.Text.Trim(),
                    MinPort = lo,
                    MaxPort = hi,
                    UdpOnly = udpOnly.IsChecked == true
                });
                if (!_settings.Current.ActiveGameFilters.Contains(FilterPreset.Custom))
                    _settings.Current.ActiveGameFilters.Add(FilterPreset.Custom);
                _settings.Save();
                _onChanged();
                Rebuild();
            }
        };
        row.Children.Add(cfName);
        row.Children.Add(cfMin);
        row.Children.Add(cfMax);
        row.Children.Add(udpOnly);
        row.Children.Add(addCf);
        stack.Children.Add(row);

        var chips = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var cf in _settings.Current.CustomFilters.ToList())
        {
            var chip = new Button { Content = $"{cf.Name} ({(cf.UdpOnly ? "UDP" : "ANY")} {cf.MinPort}-{cf.MaxPort})  ×", Margin = new Thickness(0, 0, 6, 6), Padding = new Thickness(8, 3), FontSize = 11 };
            chip.Classes.Add("ghost");
            chip.Click += (_, _) =>
            {
                _settings.Current.CustomFilters.Remove(cf);
                _settings.Save();
                _onChanged();
                Rebuild();
            };
            chips.Children.Add(chip);
        }
        stack.Children.Add(chips);
        return UiFactory.Card(stack, new Thickness(14));
    }

    private Control BuildMyFiltersSection()
    {
        var stack = new StackPanel { Spacing = 10, MaxWidth = 760, HorizontalAlignment = HorizontalAlignment.Left };

        var form = new StackPanel { Spacing = 8 };
        form.Children.Add(new TextBlock { Text = "Create Custom Filter Rule", FontSize = 13.5, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") });

        var r1 = new WrapPanel { Orientation = Orientation.Horizontal };
        var nameBox = new TextBox { Watermark = "Rule name", Width = 200, Margin = new Thickness(0, 0, 8, 6) };
        var protoCombo = new ComboBox { ItemsSource = Enum.GetValues<FilterProtocol>(), SelectedIndex = 1, Width = 92, Margin = new Thickness(0, 0, 8, 6) };
        var actionCombo = new ComboBox { ItemsSource = Enum.GetValues<FilterAction>(), SelectedIndex = 0, Width = 110, Margin = new Thickness(0, 0, 8, 6) };
        var pMin = new TextBox { Watermark = "Port min", Text = "0", Width = 82, Margin = new Thickness(0, 0, 8, 6) };
        var pMax = new TextBox { Watermark = "Port max", Text = "65535", Width = 82, Margin = new Thickness(0, 0, 0, 6) };
        r1.Children.Add(nameBox);
        r1.Children.Add(protoCombo);
        r1.Children.Add(actionCombo);
        r1.Children.Add(pMin);
        r1.Children.Add(pMax);

        var r2 = new WrapPanel { Orientation = Orientation.Horizontal };
        var cidrsBox = new TextBox { Watermark = "IP / CIDRs (comma-separated, optional)", Width = 260, Margin = new Thickness(0, 0, 8, 6) };
        var hexBox = new TextBox { Watermark = "Hex pattern (e.g. FF 00 A1, optional)", Width = 220, Margin = new Thickness(0, 0, 8, 6) };
        var lMin = new TextBox { Watermark = "Len min", Text = "0", Width = 72, Margin = new Thickness(0, 0, 8, 6) };
        var lMax = new TextBox { Watermark = "Len max", Text = "65535", Width = 72, Margin = new Thickness(0, 0, 0, 6) };
        r2.Children.Add(cidrsBox);
        r2.Children.Add(hexBox);
        r2.Children.Add(lMin);
        r2.Children.Add(lMax);

        var createBtn = new Button { Content = "+ Save Filter Rule", HorizontalAlignment = HorizontalAlignment.Left };
        createBtn.Classes.Add("rs-primary");
        createBtn.Click += (_, _) =>
        {
            var name = (nameBox.Text ?? "").Trim();
            if (string.IsNullOrEmpty(name)) return;
            int.TryParse(pMin.Text, out var ps);
            int.TryParse(pMax.Text, out var pe);
            int.TryParse(lMin.Text, out var ls);
            int.TryParse(lMax.Text, out var le);
            var cidrs = (cidrsBox.Text ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            var hexes = (hexBox.Text ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            _settings.Current.UserFilters.Add(new UserFilter
            {
                Name = name,
                Protocol = (FilterProtocol)(protoCombo.SelectedItem ?? FilterProtocol.Udp),
                Action = (FilterAction)(actionCombo.SelectedItem ?? FilterAction.Highlight),
                PortStart = Math.Clamp(ps, 0, 65535),
                PortEnd = pe > 0 ? Math.Clamp(pe, 0, 65535) : 65535,
                LenMin = Math.Clamp(ls, 0, 65535),
                LenMax = le > 0 ? Math.Clamp(le, 0, 65535) : 65535,
                IpCidrs = cidrs,
                BytesPatternsHex = hexes,
                IsActive = true
            });
            _settings.Save();
            _onChanged();
            Rebuild();
        };

        form.Children.Add(r1);
        form.Children.Add(r2);
        form.Children.Add(createBtn);
        stack.Children.Add(UiFactory.Card(form, new Thickness(14)));

        if (_settings.Current.UserFilters.Count == 0)
        {
            stack.Children.Add(new TextBlock { Text = "No custom filter rules yet.", Foreground = UiFactory.Res("TextFaint", "#6B7280"), FontSize = 12 });
            return stack;
        }

        foreach (var uf in _settings.Current.UserFilters.ToList())
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto") };
            row.Children.Add(new StackPanel
            {
                Spacing = 2,
                Children =
                {
                    new TextBlock { Text = $"{uf.Name}  [{uf.Protocol} / {uf.Action}]", FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") },
                    new TextBlock
                    {
                        Text = $"Ports {uf.PortStart}-{uf.PortEnd} | Length {uf.LenMin}-{uf.LenMax}" +
                               (uf.IpCidrs.Count > 0 ? $" | CIDRs: {string.Join(", ", uf.IpCidrs)}" : "") +
                               (uf.BytesPatternsHex.Count > 0 ? $" | Hex: {string.Join(", ", uf.BytesPatternsHex)}" : ""),
                        FontSize = 11,
                        TextWrapping = TextWrapping.Wrap,
                        Foreground = UiFactory.Res("TextMuted", "#9CA3AF")
                    }
                }
            });
            var toggle = new Button { Content = uf.IsActive ? "Active" : "Enable", Margin = new Thickness(8, 0, 6, 0), Padding = new Thickness(9, 4), FontSize = 11 };
            toggle.Classes.Add(uf.IsActive ? "rs-primary" : "ghost");
            toggle.Click += (_, _) =>
            {
                uf.IsActive = !uf.IsActive;
                _settings.Save();
                _onChanged();
                Rebuild();
            };
            Grid.SetColumn(toggle, 1);
            row.Children.Add(toggle);

            var del = new Button { Content = "Delete", Padding = new Thickness(8, 4), FontSize = 11 };
            del.Classes.Add("ghost");
            del.Foreground = UiFactory.Res("StatusDanger", "#DC2626");
            del.Click += (_, _) =>
            {
                _settings.Current.UserFilters.Remove(uf);
                _settings.Save();
                _onChanged();
                Rebuild();
            };
            Grid.SetColumn(del, 2);
            row.Children.Add(del);
            stack.Children.Add(UiFactory.Card(row, new Thickness(12, 10)));
        }
        return stack;
    }

    private void PopulateCards(WrapPanel wrap)
    {
        wrap.Children.Clear();
        var q = _search.Trim();
        foreach (var meta in FilterRegistry.All())
        {
            if (!string.IsNullOrEmpty(q) &&
                !meta.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) &&
                !meta.Description.Contains(q, StringComparison.OrdinalIgnoreCase) &&
                !meta.Platforms.Any(p => p.ToString().Contains(q, StringComparison.OrdinalIgnoreCase)))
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

            var platText = string.Join(" • ", meta.Platforms.Select(p => p.ToString()));
            inner.Children.Add(new TextBlock
            {
                Text = $"{meta.Protocol}  •  {platText}",
                FontSize = 9.5,
                Foreground = UiFactory.Res("TextFaint", "#6B7280")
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
                Width = 236,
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
        var panel = new StackPanel { Spacing = 10, MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Left };

        var header = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        header.Children.Add(new TextBlock { Text = "ISP Filters", FontSize = 14, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center });
        header.Children.Add(new Border
        {
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(8, 2),
            Background = UiFactory.Res("AccentSoftBrush", "#1A00BFA5"),
            Child = new TextBlock { Text = $"{_settings.Current.HiddenIsps.Count} RULES", FontSize = 10, FontWeight = FontWeight.Bold, Foreground = UiFactory.Res("AccentBrush", "#00BFA5") }
        });
        panel.Children.Add(header);

        var behaviorRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        behaviorRow.Children.Add(new TextBlock { Text = "When a row's ISP matches:", VerticalAlignment = VerticalAlignment.Center, Foreground = UiFactory.Res("TextSecondary", "#D1D5DB") });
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
        var input = new TextBox { Watermark = "Enter ISP name (e.g. Amazon, Cloudflare)", Width = 320 };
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
        var clearBtn = new Button { Content = "Clear All" };
        clearBtn.Classes.Add("ghost");
        clearBtn.Click += (_, _) =>
        {
            _settings.Current.HiddenIsps.Clear();
            _settings.Save(); _onChanged(); Rebuild();
        };
        addRow.Children.Add(input);
        addRow.Children.Add(addBtn);
        addRow.Children.Add(clearBtn);
        panel.Children.Add(addRow);

        var presetsWrap = new WrapPanel { Orientation = Orientation.Horizontal };
        presetsWrap.Children.Add(new TextBlock { Text = "Quick presets: ", VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 4), FontSize = 11, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") });
        foreach (var preset in IspPresets)
        {
            var exists = _settings.Current.HiddenIsps.Contains(preset, StringComparer.OrdinalIgnoreCase);
            var b = new Button { Content = exists ? $"{preset} ✓" : $"+ {preset}", Margin = new Thickness(0, 0, 6, 4), Padding = new Thickness(8, 3), FontSize = 10.5 };
            b.Classes.Add(exists ? "rs-primary" : "ghost");
            b.Click += (_, _) =>
            {
                if (exists) _settings.Current.HiddenIsps.RemoveAll(x => x.Equals(preset, StringComparison.OrdinalIgnoreCase));
                else _settings.Current.HiddenIsps.Add(preset);
                _settings.Save(); _onChanged(); Rebuild();
            };
            presetsWrap.Children.Add(b);
        }
        panel.Children.Add(presetsWrap);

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
            list.Children.Add(new TextBlock { Text = "No ISP rules configured. All ISPs will be shown until you add a rule or pick a preset.", Foreground = UiFactory.Res("TextFaint", "#6B7280") });

        panel.Children.Add(list);
        return new ScrollViewer { Content = panel };
    }

    private Control BuildDeviceTab()
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 640, HorizontalAlignment = HorizontalAlignment.Left };

        var header = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        header.Children.Add(new TextBlock { Text = "Device Filter", FontSize = 14, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center });
        header.Children.Add(new Border
        {
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(8, 2),
            Background = UiFactory.Res("AccentSoftBrush", "#1A00BFA5"),
            Child = new TextBlock { Text = $"{_settings.Current.DeviceFilterIps.Count} DEVICES", FontSize = 10, FontWeight = FontWeight.Bold, Foreground = UiFactory.Res("AccentBrush", "#00BFA5") }
        });
        panel.Children.Add(header);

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
        var clearBtn = new Button { Content = "Clear All" };
        clearBtn.Classes.Add("ghost");
        clearBtn.Click += (_, _) =>
        {
            _settings.Current.DeviceFilterIps.Clear();
            _settings.Save(); _onChanged(); Rebuild();
        };
        addRow.Children.Add(input);
        addRow.Children.Add(addBtn);
        addRow.Children.Add(clearBtn);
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
            list.Children.Add(new TextBlock { Text = "All traffic will be shown. Add an IPv4 above to focus capture on specific consoles/hosts.", Foreground = UiFactory.Res("TextFaint", "#6B7280") });

        panel.Children.Add(list);
        return new ScrollViewer { Content = panel };
    }
}
