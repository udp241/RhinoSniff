using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using RhinoSniff.Avalonia.Services;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Avalonia.Views;

public sealed class SettingsView : UserControl
{
    private static readonly string[] FontOptions = { "Inter", "Gotham", "Segoe UI", "Consolas", "Cascadia Code", "Verdana", "Tahoma", "Arial", "Calibri" };
    private static readonly (string Key, string Label)[] HotkeyDefs =
    {
        ("ToggleCapture", "Start / Stop Capture"),
        ("ClearCapture", "Clear Capture Rows"),
        ("SwitchTrafficView", "Switch All / Filtered Tab"),
        ("GoToNetworkMonitor", "Go to Network Monitor"),
        ("GoToPacketFilters", "Go to Packet Filters"),
        ("GoToSettings", "Go to Settings"),
        ("QuickExportCsv", "Quick Export CSV")
    };

    private readonly SettingsService _settings;
    private readonly GeoIpService _geo;
    private readonly Action _onChanged;
    private readonly Func<AdapterInfo?>? _getAdapter;
    private string _tab = "network";

    public SettingsView(SettingsService settings, GeoIpService geo, Action onChanged, Func<AdapterInfo?>? getAdapter = null)
    {
        _settings = settings;
        _geo = geo;
        _onChanged = onChanged;
        _getAdapter = getAdapter;
        Margin = new Thickness(18, 16);
        Rebuild();
    }

    public void Refresh() => Rebuild();

    public void SelectTab(string tab)
    {
        _tab = tab;
        Rebuild();
    }

    private void Rebuild()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*") };
        root.Children.Add(UiFactory.PageHeader("Settings", "Network, general behavior, hotkeys, appearance, and performance tuning."));

        var tabs = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
        void AddTab(string id, string label)
        {
            var b = UiFactory.PillButton(label, _tab == id, () => SelectTab(id));
            b.Margin = new Thickness(0, 0, 6, 4);
            tabs.Children.Add(b);
        }
        AddTab("network", "Network");
        AddTab("general", "General");
        AddTab("hotkeys", "Hotkeys");
        AddTab("appearance", "Appearance");
        AddTab("performance", "Performance");
        Grid.SetRow(tabs, 1);
        root.Children.Add(tabs);

        Control body = _tab switch
        {
            "network" => BuildNetworkTab(),
            "general" => BuildGeneralTab(),
            "hotkeys" => BuildHotkeysTab(),
            "performance" => BuildPerformanceTab(),
            _ => BuildAppearanceTab()
        };
        var scroller = new ScrollViewer { Content = body };
        Grid.SetRow(scroller, 2);
        root.Children.Add(scroller);
        Content = root;
    }

    private Control BuildNetworkTab()
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Left };
        var adapter = _getAdapter?.Invoke();
        var up = adapter?.IsUp == true; var upCol = up ? Color.Parse("#22C55E") : Color.Parse("#DC2626"); var badge = new Border { CornerRadius = new CornerRadius(10), Padding = new Thickness(7, 2), Background = new SolidColorBrush(Color.FromArgb(36, upCol.R, upCol.G, upCol.B)), Child = new TextBlock { Text = adapter == null ? "NONE" : (up ? "● UP" : "● DOWN"), FontSize = 9.5, FontWeight = FontWeight.Bold, Foreground = new SolidColorBrush(upCol) } }; var aRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") }; var aMeta = new StackPanel { Spacing = 4 }; aMeta.Children.Add(new TextBlock { Text = adapter == null ? "No adapter selected" : adapter.Name, FontSize = 13.5, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") }); var sMeta = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 }; sMeta.Children.Add(badge); if (!string.IsNullOrWhiteSpace(adapter?.Description) && adapter.Description != adapter.Name) sMeta.Children.Add(new TextBlock { Text = adapter.Description, FontSize = 11, Foreground = UiFactory.Res("TextMuted", "#9CA3AF"), VerticalAlignment = VerticalAlignment.Center }); aMeta.Children.Add(sMeta); aRow.Children.Add(aMeta); if (!string.IsNullOrWhiteSpace(adapter?.IpAddress)) { var ipChip = new Border { Background = UiFactory.Res("InputBg", "#1A1A28"), BorderBrush = UiFactory.Res("CardBorder", "#2A2A35"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(5), Padding = new Thickness(9, 4), VerticalAlignment = VerticalAlignment.Center, Child = new TextBlock { Text = adapter.IpAddress, FontSize = 11, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextSecondary", "#D1D5DB") } }; Grid.SetColumn(ipChip, 1); aRow.Children.Add(ipChip); } panel.Children.Add(UiFactory.Card(aRow, new Thickness(14)));

        var autoDetect = Toggle("Auto-detect new network interfaces", _settings.Current.AutoDetectInterfaces, v => _settings.Current.AutoDetectInterfaces = v);
        var showInactive = Toggle("Show inactive interfaces in selector", !_settings.Current.HideInterfaces, v => _settings.Current.HideInterfaces = !v);
        var rememberIf = Toggle("Remember selected adapter", _settings.Current.RememberInterface, v => _settings.Current.RememberInterface = v);
        var inspectMode = Toggle("Network Inspect Mode (keep recent packet payloads per flow)", _settings.Current.NetworkInspectMode, v => _settings.Current.NetworkInspectMode = v);
        var disableWarn = Toggle("Disable remote network warning", _settings.Current.DisableRemoteNetworkWarning, v => _settings.Current.DisableRemoteNetworkWarning = v);

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 8,
            Children = { UiFactory.FieldLabel("Interface & Capture"), autoDetect, showInactive, rememberIf, inspectMode, disableWarn }
        }, new Thickness(14)));
        return panel;
    }

    private Control BuildGeneralTab()
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Left };

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 8,
            Children =
            {
                UiFactory.FieldLabel("General"),
                Toggle("Enable notifications", _settings.Current.EnableNotifications, v => _settings.Current.EnableNotifications = v),
                Toggle("Enable Discord Rich Presence", _settings.Current.DiscordStatus, v => _settings.Current.DiscordStatus = v),
                Toggle("Auto-save capture data on exit", _settings.Current.AutoSaveCapture, v => _settings.Current.AutoSaveCapture = v),
                Toggle("Auto-remove inactive IPs (30s idle)", _settings.Current.AutoRemoveInactive, v => _settings.Current.AutoRemoveInactive = v)
            }
        }, new Thickness(14)));

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 8,
            Children =
            {
                UiFactory.FieldLabel("Display & Behavior"),
                Toggle("Show country flags", _settings.Current.ShowFlags, v => _settings.Current.ShowFlags = v),
                Toggle("Auto GeoIP / ISP lookup for public IPs", _settings.Current.Geolocate, v => _settings.Current.Geolocate = v),
                Toggle("Show 'All Traffic' tab", _settings.Current.ShowOtherInfoTab, v => _settings.Current.ShowOtherInfoTab = v),
                Toggle("Hardware acceleration", _settings.Current.HardwareAccel, v => _settings.Current.HardwareAccel = v),
                Toggle("Stay on top of all windows", _settings.Current.TopMost, v => _settings.Current.TopMost = v),
                Toggle("Sound on new connection", _settings.Current.SoundAlerts, v => _settings.Current.SoundAlerts = v),
                Toggle("Automatically show control panel", _settings.Current.AutoShowPanel, v => _settings.Current.AutoShowPanel = v),
                Toggle("Packet Analyser (right-click Inspect Flow)", _settings.Current.PacketAnalyser, v => _settings.Current.PacketAnalyser = v),
                Toggle("IP Labels (right-click Create IP label)", _settings.Current.EnableLabels, v => _settings.Current.EnableLabels = v)
            }
        }, new Thickness(14)));

        var openDir = new Button { Content = "Open Config Folder" };
        openDir.Classes.Add("ghost");
        openDir.Click += (_, _) =>
        {
            try { Process.Start(new ProcessStartInfo(AppPaths.DataDir) { UseShellExecute = true }); } catch { }
        };
        var discordBtn = new Button { Content = "Join Discord" };
        discordBtn.Classes.Add("ghost");
        discordBtn.Click += (_, _) =>
        {
            try { Process.Start(new ProcessStartInfo("https://discord.gg/icmp") { UseShellExecute = true }); } catch { }
        };
        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Children = { openDir, discordBtn }
        }, new Thickness(14)));
        return panel;
    }

    private Control BuildHotkeysTab()
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Left };
        var boundCount = _settings.Current.Hotkeys.Values.Count(v => !string.IsNullOrWhiteSpace(v));

        var hdr = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto") };
        hdr.Children.Add(new Border
        {
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(9, 3),
            Background = UiFactory.Res("AccentSoftBrush", "#1A00BFA5"),
            Child = new TextBlock { Text = $"{boundCount} BOUND", FontSize = 10, FontWeight = FontWeight.Bold, Foreground = UiFactory.Res("AccentBrush", "#00BFA5") }
        });
        var resetAll = new Button { Content = "Reset All" };
        resetAll.Classes.Add("ghost");
        resetAll.Click += (_, _) =>
        {
            _settings.Current.Hotkeys.Clear();
            _settings.Save();
            _onChanged();
            Rebuild();
        };
        Grid.SetColumn(resetAll, 2);
        hdr.Children.Add(resetAll);
        panel.Children.Add(hdr);

        panel.Children.Add(new TextBlock
        {
            Text = "Enter shortcuts like Ctrl+Shift+S, Ctrl+L, or F9 (leave blank to unbind). Active inside the main window.",
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Foreground = UiFactory.Res("TextMuted", "#9CA3AF")
        });

        var list = new StackPanel { Spacing = 6 };
        foreach (var (key, label) in HotkeyDefs)
        {
            _settings.Current.Hotkeys.TryGetValue(key, out var cur);
            var box = new TextBox { Text = cur ?? "", Watermark = "Unbound", Width = 160 };
            var save = new Button { Content = "Save", Padding = new Thickness(10, 4), FontSize = 11 };
            save.Classes.Add("ghost");
            save.Click += (_, _) =>
            {
                var v = (box.Text ?? "").Trim();
                if (string.IsNullOrEmpty(v)) _settings.Current.Hotkeys.Remove(key);
                else _settings.Current.Hotkeys[key] = v;
                _settings.Save();
                _onChanged();
                Rebuild();
            };
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto") };
            row.Children.Add(new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") });
            Grid.SetColumn(box, 1);
            box.Margin = new Thickness(8, 0, 6, 0);
            row.Children.Add(box);
            Grid.SetColumn(save, 2);
            row.Children.Add(save);
            list.Children.Add(UiFactory.Card(row, new Thickness(12, 8)));
        }
        panel.Children.Add(list);
        return panel;
    }

    private Control BuildAppearanceTab()
    {
        var panel = new StackPanel { Spacing = 12, MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Left };

        var modeRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        modeRow.Children.Add(UiFactory.PillButton("Dark", _settings.Current.DarkMode, () =>
        {
            _settings.Current.DarkMode = true;
            _settings.Save();
            ApplyTheme();
            Rebuild();
        }));
        modeRow.Children.Add(UiFactory.PillButton("Light", !_settings.Current.DarkMode, () =>
        {
            _settings.Current.DarkMode = false;
            _settings.Save();
            ApplyTheme();
            Rebuild();
        }));

        var swatchRow = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var (name, hex) in ThemePalette.AccentPresets)
        {
            var c = Color.Parse(hex);
            var btn = new Button
            {
                Content = name,
                Margin = new Thickness(0, 0, 6, 6),
                Padding = new Thickness(10, 5),
                CornerRadius = new CornerRadius(5),
                Background = new SolidColorBrush(Color.FromArgb(40, c.R, c.G, c.B)),
                BorderBrush = new SolidColorBrush(c),
                BorderThickness = new Thickness(_settings.Current.AccentColorHex.Equals(hex, StringComparison.OrdinalIgnoreCase) ? 2 : 1),
                Foreground = new SolidColorBrush(c),
                FontSize = 11
            };
            btn.Click += (_, _) =>
            {
                _settings.Current.AccentColorHex = hex;
                _settings.Save();
                ApplyTheme();
                Rebuild();
            };
            swatchRow.Children.Add(btn);
        }

        var resetAccent = new Button { Content = "Reset Accent to Default", HorizontalAlignment = HorizontalAlignment.Left };
        resetAccent.Classes.Add("ghost");
        resetAccent.Click += (_, _) =>
        {
            _settings.Current.AccentColorHex = "#00BFA5";
            _settings.Save();
            ApplyTheme();
            Rebuild();
        };

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 10,
            Children = { UiFactory.FieldLabel("Theme"), modeRow, UiFactory.FieldLabel("Accent Color"), swatchRow, resetAccent }
        }, new Thickness(14)));

        var fontCombo = new ComboBox { ItemsSource = FontOptions, Width = 220 };
        var idx = Array.FindIndex(FontOptions, f => f.Equals(_settings.Current.FontFamily, StringComparison.OrdinalIgnoreCase));
        fontCombo.SelectedIndex = idx >= 0 ? idx : 0;
        fontCombo.SelectionChanged += (_, _) =>
        {
            if (fontCombo.SelectedItem is string f)
            {
                _settings.Current.FontFamily = f;
                _settings.Save();
                _onChanged();
            }
        };

        var bgLabel = new TextBlock
        {
            Text = string.IsNullOrWhiteSpace(_settings.Current.BackgroundPath) ? "Selected: None" : $"Selected: {Path.GetFileName(_settings.Current.BackgroundPath)}",
            FontSize = 11.5,
            Foreground = UiFactory.Res("TextMuted", "#9CA3AF")
        };
        var pickBg = new Button { Content = "Pick image..." };
        pickBg.Classes.Add("ghost");
        pickBg.Click += async (_, _) =>
        {
            var top = TopLevel.GetTopLevel(this);
            if (top == null) return;
            var files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Select Background Image",
                AllowMultiple = false,
                FileTypeFilter = new[] { new FilePickerFileType("Images") { Patterns = new[] { "*.png", "*.jpg", "*.jpeg", "*.bmp", "*.gif" } } }
            });
            var path = files.FirstOrDefault()?.TryGetLocalPath();
            if (!string.IsNullOrEmpty(path))
            {
                _settings.Current.BackgroundPath = path;
                _settings.Save();
                _onChanged();
                Rebuild();
            }
        };
        var clearBg = new Button { Content = "Clear" };
        clearBg.Classes.Add("ghost");
        clearBg.Click += (_, _) =>
        {
            _settings.Current.BackgroundPath = "";
            _settings.Save();
            _onChanged();
            Rebuild();
        };

        var resetAll = new Button { Content = "Reset Appearance", HorizontalAlignment = HorizontalAlignment.Left };
        resetAll.Classes.Add("ghost");
        resetAll.Click += (_, _) =>
        {
            _settings.Current.DarkMode = true;
            _settings.Current.AccentColorHex = "#00BFA5";
            _settings.Current.FontFamily = "Inter";
            _settings.Current.BackgroundPath = "";
            _settings.Save();
            ApplyTheme();
            Rebuild();
        };

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                UiFactory.FieldLabel("Font Family"),
                fontCombo,
                UiFactory.FieldLabel("Background Image"),
                bgLabel,
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { pickBg, clearBg } },
                resetAll
            }
        }, new Thickness(14)));
        return panel;
    }

    private Control BuildPerformanceTab()
    {
        var panel = new StackPanel { Spacing = 12, MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Left };

        var maxBox = new TextBox { Text = _settings.Current.MaxPacketsInMemory.ToString(), Width = 100 };
        var maxSlider = new Slider { Minimum = 500, Maximum = 100000, Value = Math.Clamp(_settings.Current.MaxPacketsInMemory, 500, 100000) };
        var maxMinus = new Button { Content = "−", Padding = new Thickness(8, 3) }; maxMinus.Classes.Add("ghost");
        var maxPlus = new Button { Content = "+", Padding = new Thickness(8, 3) }; maxPlus.Classes.Add("ghost");
        void SetMax(int v)
        {
            v = Math.Clamp(v, 500, 100000);
            _settings.Current.MaxPacketsInMemory = v;
            maxBox.Text = v.ToString();
            maxSlider.Value = v;
            _settings.Save();
            _onChanged();
        }
        maxMinus.Click += (_, _) => SetMax(_settings.Current.MaxPacketsInMemory - 1000);
        maxPlus.Click += (_, _) => SetMax(_settings.Current.MaxPacketsInMemory + 1000);
        maxSlider.PropertyChanged += (_, e) =>
        {
            if (e.Property == Slider.ValueProperty && Math.Abs((int)maxSlider.Value - _settings.Current.MaxPacketsInMemory) >= 50)
                SetMax((int)maxSlider.Value);
        };
        maxBox.LostFocus += (_, _) => { if (int.TryParse(maxBox.Text, out var v)) SetMax(v); };

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 8,
            Children =
            {
                UiFactory.FieldLabel("Maximum IPs in memory"),
                new TextBlock { Text = "Caps the number of unique IP rows kept in the monitor grid.", FontSize = 11, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") },
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Children = { maxMinus, maxBox, maxPlus } },
                maxSlider
            }
        }, new Thickness(14)));

        var bufBox = new TextBox { Text = _settings.Current.CaptureBufferSizeKb.ToString(), Width = 100 };
        var bufSlider = new Slider { Minimum = 256, Maximum = 16384, Value = Math.Clamp(_settings.Current.CaptureBufferSizeKb, 256, 16384) };
        var bufMinus = new Button { Content = "−", Padding = new Thickness(8, 3) }; bufMinus.Classes.Add("ghost");
        var bufPlus = new Button { Content = "+", Padding = new Thickness(8, 3) }; bufPlus.Classes.Add("ghost");
        void SetBuf(int v)
        {
            v = Math.Clamp(v, 256, 16384);
            _settings.Current.CaptureBufferSizeKb = v;
            bufBox.Text = v.ToString();
            bufSlider.Value = v;
            _settings.Save();
        }
        bufMinus.Click += (_, _) => SetBuf(_settings.Current.CaptureBufferSizeKb - 256);
        bufPlus.Click += (_, _) => SetBuf(_settings.Current.CaptureBufferSizeKb + 256);
        bufSlider.PropertyChanged += (_, e) =>
        {
            if (e.Property == Slider.ValueProperty && Math.Abs((int)bufSlider.Value - _settings.Current.CaptureBufferSizeKb) >= 64)
                SetBuf((int)bufSlider.Value);
        };
        bufBox.LostFocus += (_, _) => { if (int.TryParse(bufBox.Text, out var v)) SetBuf(v); };

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 8,
            Children =
            {
                UiFactory.FieldLabel("Capture buffer size (KB)"),
                new TextBlock { Text = "Kernel-level pcap buffer hint. Larger buffers reduce drops under heavy load.", FontSize = 11, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") },
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Children = { bufMinus, bufBox, bufPlus } },
                bufSlider
            }
        }, new Thickness(14)));

        var cacheText = new TextBlock { Text = $"Cached GeoIP entries: {_geo.CacheCount}", Foreground = UiFactory.Res("TextSecondary", "#D1D5DB"), FontSize = 11.5 };
        var clearCache = new Button { Content = "Clear GeoIP Cache", HorizontalAlignment = HorizontalAlignment.Left };
        clearCache.Classes.Add("ghost");
        clearCache.Click += (_, _) => { _geo.ClearCache(); cacheText.Text = "Cached GeoIP entries: 0"; };

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 8,
            Children =
            {
                UiFactory.FieldLabel("Storage"),
                new TextBlock { Text = $"Config directory: {AppPaths.DataDir}", FontSize = 11.5, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") },
                cacheText,
                clearCache
            }
        }, new Thickness(14)));
        return panel;
    }

    private CheckBox Toggle(string text, bool initial, Action<bool> setter)
    {
        var cb = new CheckBox { Content = text, IsChecked = initial };
        cb.IsCheckedChanged += (_, _) =>
        {
            setter(cb.IsChecked == true);
            _settings.Save();
            _onChanged();
        };
        return cb;
    }

    private void ApplyTheme()
    {
        if (Application.Current != null)
            ThemeHelper.Apply(Application.Current, _settings.Current.DarkMode, _settings.Current.AccentColorHex);
        _onChanged();
    }
}
