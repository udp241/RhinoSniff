using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using RhinoSniff.Avalonia.Services;
using RhinoSniff.Avalonia.Views;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Avalonia;

public partial class MainWindow : Window
{
    private readonly IPlatformServices _platform;
    private readonly SettingsService _settings;
    private readonly GeoIpService _geo;
    private readonly IpStorageService _storage;

    private readonly ConcurrentDictionary<string, CaptureRow> _rowsByIp = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<CaptureRow> _rowOrder = new();
    private readonly object _orderLock = new();
    private readonly ObservableCollection<CaptureRow> _visibleRows = new();
    private readonly DispatcherTimer _uiTimer;

    private readonly FiltersView _filtersView;
    private readonly ArpView _arpView;
    private readonly TrafficControlView _tcView;
    private readonly HotspotView _hotspotView;
    private readonly ToolsView _toolsView;
    private readonly IpStorageView _storageView;
    private readonly FaqView _faqView;
    private readonly SettingsView _settingsView;

    private List<AdapterInfo> _adapters = new();
    private AdapterInfo? _selectedAdapter;
    private bool _filteredTab;
    private string _protoFilter = "BOTH";
    private string _search = "";
    private bool _sidebarCollapsed;
    private bool _dirty;
    private long _totalPkts;
    private long _totalIn;
    private long _totalOut;

    public MainWindow(IPlatformServices platform, SettingsService settings, GeoIpService geo, IpStorageService storage)
    {
        InitializeComponent();
        BreathingBorderManager.Register(this, FrameTop, FrameBottom, FrameLeft, FrameRight);
        _platform = platform;
        _settings = settings;
        _geo = geo;
        _storage = storage;

        MainGrid.ItemsSource = _visibleRows;
        MainGrid.LoadingRow += (_, ev) =>
        {
            if (ev.Row.DataContext is CaptureRow r)
            {
                ev.Row.Opacity = r.IsDimmed ? 0.38 : 1.0;
                r.PropertyChanged += (_, pe) =>
                {
                    if (pe.PropertyName == nameof(CaptureRow.IsDimmed))
                        Dispatcher.UIThread.Post(() => ev.Row.Opacity = r.IsDimmed ? 0.38 : 1.0);
                };
            }
        };
        PlatformVerText.Text = $"{_platform.PlatformName}  •  v3.0.3.0";

        _filtersView = new FiltersView(_settings, () => { _dirty = true; RefreshStats(); });
        _arpView = new ArpView(_platform.Arp, () => _selectedAdapter);
        _tcView = new TrafficControlView(_platform.TrafficControl, _settings, () => _selectedAdapter);
        _hotspotView = new HotspotView(_platform.Hotspot);
        _toolsView = new ToolsView(_platform.Tools, _geo);
        _storageView = new IpStorageView(_storage, SyncLabelsToRows);
        _faqView = new FaqView(_platform.PlatformName);
        _settingsView = new SettingsView(_settings, _geo, ApplyDisplaySettings);

        _platform.Capture.PacketReceived += OnPacketReceived;
        _platform.Capture.StatusChanged += msg => Dispatcher.UIThread.Post(() => StatusBarText.Text = msg);

        LoadAdapters();

        _uiTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(300) };
        _uiTimer.Tick += (_, _) =>
        {
            if (_dirty)
            {
                _dirty = false;
                RebuildVisibleRows();
            }
            foreach (var r in _visibleRows)
            {
                r.UpdateLastSeenText();
                r.RefreshDisplay();
            }
            RefreshStats();
        };
        _uiTimer.Start();

        var args = Environment.GetCommandLineArgs();
        if (args.Contains("--smoke-test"))
        {
            Console.WriteLine($"SMOKE_OK platform={_platform.PlatformName} adapters={_adapters.Count} filters={FilterRegistry.All().Count()}");
            Opened += (_, _) => Dispatcher.UIThread.Post(Close);
        }
        else if (args.Contains("--autostart"))
        {
            Opened += async (_, _) => await ToggleCaptureAsync();
        }

        ApplyDisplaySettings();
    }

    private void LoadAdapters()
    {
        _adapters = _platform.Capture.ListAdapters().ToList();
        AdapterCombo.ItemsSource = _adapters;

        var preferred = _settings.Current.RememberInterface && !string.IsNullOrWhiteSpace(_settings.Current.InterfaceName)
            ? _adapters.FirstOrDefault(a => a.Name == _settings.Current.InterfaceName || a.Id == _settings.Current.InterfaceName)
            : null;
        preferred ??= _adapters.FirstOrDefault(a => a.IsUp && !a.IsLoopback && !string.IsNullOrEmpty(a.IpAddress))
                      ?? _adapters.FirstOrDefault(a => a.Name == "eth0")
                      ?? _adapters.FirstOrDefault();

        if (preferred != null)
        {
            AdapterCombo.SelectedItem = preferred;
            _selectedAdapter = preferred;
        }
    }

    private void AdapterCombo_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (AdapterCombo.SelectedItem is AdapterInfo info)
        {
            _selectedAdapter = info;
            if (_settings.Current.RememberInterface)
            {
                _settings.Current.InterfaceName = info.Name;
                _settings.Save();
            }
        }
    }

    private async void SniffBtn_Click(object? sender, RoutedEventArgs e) => await ToggleCaptureAsync();

    private async Task ToggleCaptureAsync()
    {
        if (_platform.Capture.IsCapturing)
        {
            _platform.Capture.StopCapture();
            UpdateCaptureVisuals(false);
            return;
        }

        if (_selectedAdapter == null)
        {
            StatusBarText.Text = "No adapter selected.";
            return;
        }

        try
        {
            await _platform.Capture.StartCaptureAsync(_selectedAdapter);
            UpdateCaptureVisuals(true);
        }
        catch (Exception ex)
        {
            StatusBarText.Text = $"Capture failed: {ex.Message}";
            UpdateCaptureVisuals(false);
        }
    }

    private void UpdateCaptureVisuals(bool capturing)
    {
        if (capturing)
        {
            SniffBtn.Classes.Clear();
            SniffBtn.Classes.Add("rs-danger");
            SniffLabel.Text = "STOP";
            SniffIcon.Data = StreamGeometry.Parse("M18,18H6V6H18V18Z");
            StateText.Text = "CAPTURING";
            StateText.Foreground = SolidColorBrush.Parse("#22C55E");
            StateDot.Fill = SolidColorBrush.Parse("#22C55E");
            StatePill.Background = new SolidColorBrush(Color.FromArgb(36, 0x22, 0xC5, 0x5E));
            FooterDot.Fill = SolidColorBrush.Parse("#22C55E");
            Title = $"RhinoSniff v3.0.3.0 — Capturing ({_selectedAdapter?.Name})";
        }
        else
        {
            SniffBtn.Classes.Clear();
            SniffBtn.Classes.Add("rs-primary");
            SniffLabel.Text = "SNIFF";
            SniffIcon.Data = StreamGeometry.Parse("M8,5.14V19.14L19,12.14L8,5.14Z");
            StateText.Text = "IDLE";
            StateText.Foreground = SolidColorBrush.Parse("#9CA3AF");
            StateDot.Fill = SolidColorBrush.Parse("#9CA3AF");
            StatePill.Background = new SolidColorBrush(Color.FromArgb(32, 0x9C, 0xA3, 0xAF));
            Title = "RhinoSniff v3.0.3.0";
        }
    }

    private void OnPacketReceived(PacketSample pkt)
    {
        var remoteIp = pkt.IsOutbound ? pkt.DestIp : pkt.SourceIp;
        var remotePort = pkt.IsOutbound ? pkt.DestPort : pkt.SourcePort;

        var deviceIps = _settings.Current.DeviceFilterIps;
        if (deviceIps.Count > 0 &&
            !deviceIps.Contains(pkt.SourceIp.ToString(), StringComparer.OrdinalIgnoreCase) &&
            !deviceIps.Contains(pkt.DestIp.ToString(), StringComparer.OrdinalIgnoreCase))
            return;

        var (matched, action, label) = PacketMatcher.Evaluate(pkt, _settings.Current);
        if (matched && action == FilterAction.Discard) return;

        var ipStr = remoteIp.ToString();
        CaptureRow? created = null;
        var row = _rowsByIp.GetOrAdd(ipStr, key =>
        {
            var r = new CaptureRow
            {
                IpAddress = key,
                Protocol = pkt.Protocol
            };
            created = r;
            var cached = _geo.TryGetCached(key);
            if (cached != null)
            {
                ApplyGeo(r, cached);
            }
            else if (GeoIpService.IsPrivateOrSpecial(remoteIp))
            {
                r.Country = "Local";
                r.Isp = "LAN / Private";
            }
            r.Label = ResolveLabel(key);
            return r;
        });

        if (created != null && ReferenceEquals(created, row))
        {
            lock (_orderLock) _rowOrder.Add(row);
        }

        lock (row)
        {
            if (remotePort > 0) row.Ports.Add(remotePort);
            row.UpdatePortsText();
            if (pkt.Protocol == "TCP") row.HasTcp = true;
            else row.HasUdp = true;
            row.Protocol = (row.HasTcp && row.HasUdp) ? "BOTH" : (row.HasTcp ? "TCP" : "UDP");
            row.Packets++;
            if (pkt.IsOutbound) row.BytesOut += pkt.Length;
            else row.BytesIn += pkt.Length;
            row.LastSeen = DateTime.UtcNow;
            if (matched && action == FilterAction.Highlight)
            {
                row.IsFiltered = true;
                if (string.IsNullOrEmpty(row.Label) && !string.IsNullOrEmpty(label))
                    row.Label = label;
            }
        }

        Interlocked.Increment(ref _totalPkts);
        if (pkt.IsOutbound) Interlocked.Add(ref _totalOut, pkt.Length);
        else Interlocked.Add(ref _totalIn, pkt.Length);

        if (_settings.Current.Geolocate && !row.GeoRequested && !GeoIpService.IsPrivateOrSpecial(remoteIp))
        {
            row.GeoRequested = true;
            _ = Task.Run(async () =>
            {
                var geo = await _geo.LookupAsync(ipStr).ConfigureAwait(false);
                if (geo != null)
                {
                    Dispatcher.UIThread.Post(() =>
                    {
                        ApplyGeo(row, geo);
                        _dirty = true;
                    });
                }
            });
        }

        _dirty = true;
    }

    private static void ApplyGeo(CaptureRow row, GeolocationResponse geo)
    {
        if (!string.IsNullOrWhiteSpace(geo.Country)) row.Country = geo.Country;
        if (!string.IsNullOrWhiteSpace(geo.CountryCode)) row.CountryCode = geo.CountryCode;
        if (!string.IsNullOrWhiteSpace(geo.City)) row.City = geo.City;
        if (!string.IsNullOrWhiteSpace(geo.Region)) row.Region = geo.Region;
        if (!string.IsNullOrWhiteSpace(geo.Isp)) row.Isp = geo.Isp;
    }

    private bool RowVisible(CaptureRow r, string q, List<string> hiddenIsps)
    {
        if (_filteredTab && !r.IsFiltered) return false;
        if (_protoFilter == "TCP" && r.Protocol != "TCP") return false;
        if (_protoFilter == "UDP" && r.Protocol != "UDP") return false;
        var ispMatch = hiddenIsps.Count > 0 && !string.IsNullOrEmpty(r.Isp) &&
                       hiddenIsps.Any(h => r.Isp.Contains(h, StringComparison.OrdinalIgnoreCase));
        if (ispMatch && _settings.Current.IspFilterBehavior == IspFilterBehavior.Hide)
            return false;
        r.IsDimmed = ispMatch && _settings.Current.IspFilterBehavior == IspFilterBehavior.Dim;
        if (!string.IsNullOrEmpty(q))
        {
            var hit = r.IpAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                      r.PortsText.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                      r.Country.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                      r.City.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                      r.Region.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                      r.Isp.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                      r.Label.Contains(q, StringComparison.OrdinalIgnoreCase);
            if (!hit) return false;
        }
        return true;
    }

    private void RebuildVisibleRows()
    {
        var q = _search.Trim();
        var hiddenIsps = _settings.Current.HiddenIsps;
        List<CaptureRow> all;
        lock (_orderLock) all = _rowOrder.Where(r => _rowsByIp.ContainsKey(r.IpAddress)).ToList();
        var maxPkts = all.Count > 0 ? Math.Max(1L, all.Max(r => r.Packets)) : 1L;

        var desired = new List<CaptureRow>();
        var orderIndex = new Dictionary<CaptureRow, int>();
        for (var i = 0; i < all.Count; i++)
        {
            var r = all[i];
            orderIndex[r] = i;
            r.PacketsBarWidth = Math.Max(3, (r.Packets / (double)maxPkts) * 62.0);
            if (RowVisible(r, q, hiddenIsps)) desired.Add(r);
        }

        var wanted = new HashSet<CaptureRow>(desired);
        for (var i = _visibleRows.Count - 1; i >= 0; i--)
        {
            if (!wanted.Contains(_visibleRows[i]))
                _visibleRows.RemoveAt(i);
        }

        var shown = new HashSet<CaptureRow>(_visibleRows);
        foreach (var r in desired)
        {
            if (shown.Contains(r)) continue;
            var at = _visibleRows.Count;
            var myIndex = orderIndex[r];
            for (var i = 0; i < _visibleRows.Count; i++)
            {
                if (orderIndex.TryGetValue(_visibleRows[i], out var other) && other > myIndex)
                {
                    at = i;
                    break;
                }
            }
            _visibleRows.Insert(at, r);
            shown.Add(r);
        }
    }

    private void RefreshStats()
    {
        var all = _rowsByIp.Values.ToList();
        var tcp = all.Count(r => r.Protocol == "TCP");
        var udp = all.Count(r => r.Protocol == "UDP");
        var both = all.Count(r => r.Protocol == "BOTH");

        TcpCountText.Text = $"TCP  {tcp}";
        UdpCountText.Text = $"UDP  {udp}";
        BothCountText.Text = $"BOTH  {both}";
        HostsTotalText.Text = $"{_visibleRows.Count} hosts";
        PktsTotalText.Text = $"{Interlocked.Read(ref _totalPkts):N0} pkts";
        BytesInTotalText.Text = $"In {CaptureRow.FormatBytes(Interlocked.Read(ref _totalIn))}";
        BytesOutTotalText.Text = $"Out {CaptureRow.FormatBytes(Interlocked.Read(ref _totalOut))}";
        var fc = _settings.Current.ActiveGameFilters.Count + _settings.Current.UserFilters.Count(f => f.IsActive);
        ActiveFiltersText.Text = fc > 0 ? $"{fc} filter(s) active" : "";
    }

    private void Nav_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string tag) return;
        SetActiveNav(btn);
        if (tag == "network")
        {
            NetworkPage.IsVisible = true;
            SubPageHost.IsVisible = false;
            return;
        }
        NetworkPage.IsVisible = false;
        SubPageHost.IsVisible = true;
        SubPageHost.Content = tag switch
        {
            "arp" => ShowArp(),
            "tc" => _tcView,
            "hotspot" => _hotspotView,
            "tools" => _toolsView,
            "storage" => ShowStorage(),
            "faq" => _faqView,
            "settings" => _settingsView,
            _ => _filtersView
        };
    }

    private Control ShowArp() { _arpView.RefreshGateway(); return _arpView; }

    private Control ShowStorage()
    {
        _storageView.Refresh();
        return _storageView;
    }

    private void NavFiltersToggle_Click(object? sender, RoutedEventArgs e)
    {
        FilterSubMenu.IsVisible = !FilterSubMenu.IsVisible;
        SetActiveNav(NavFilters);
        NetworkPage.IsVisible = false;
        SubPageHost.IsVisible = true;
        SubPageHost.Content = _filtersView;
    }

    private void NavFilterSub_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string tab) return;
        SetActiveNav(NavFilters);
        NetworkPage.IsVisible = false;
        SubPageHost.IsVisible = true;
        _filtersView.SelectTab(tab);
        SubPageHost.Content = _filtersView;
    }

    private void SetActiveNav(Button active)
    {
        foreach (var b in new[] { NavNetwork, NavFilters, NavArp, NavTc, NavHotspot, NavTools, NavIpStorage, NavFaq, NavSettings })
            b.Classes.Remove("active");
        active.Classes.Add("active");
    }

    private void CollapseBtn_Click(object? sender, RoutedEventArgs e)
    {
        _sidebarCollapsed = !_sidebarCollapsed;
        SidebarBorder.Width = _sidebarCollapsed ? 52 : 190;
        BrandPanel.IsVisible = !_sidebarCollapsed;
        AdapterPanel.IsVisible = !_sidebarCollapsed;
        ActionPanel.IsVisible = !_sidebarCollapsed;
        FooterPanel.IsVisible = !_sidebarCollapsed;
        FilterSubMenu.IsVisible = false;
        CollapseIcon.Data = StreamGeometry.Parse(_sidebarCollapsed
            ? "M8.59,16.58L13.17,12L8.59,7.41L10,6L16,12L10,18L8.59,16.58Z"
            : "M15.41,16.58L10.83,12L15.41,7.41L14,6L8,12L14,18L15.41,16.58Z");
    }

    private void TrafficTab_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string tag) return;
        _filteredTab = tag == "filtered";
        var accentBg = UiFactory.Res("AccentSoftBrush", "#1A00BFA5");
        var accent = UiFactory.Res("AccentBrush", "#00BFA5");
        var inactiveBg = UiFactory.Res("TabInactiveBg", "#151520");
        var inactiveText = UiFactory.Res("TextMuted", "#9CA3AF");
        var inactiveBorder = UiFactory.Res("TabInactiveBorder", "#2A2A35");

        TabAllBtn.Background = _filteredTab ? inactiveBg : accentBg;
        TabAllBtn.Foreground = _filteredTab ? inactiveText : accent;
        TabAllBtn.BorderBrush = _filteredTab ? inactiveBorder : accent;

        TabFilteredBtn.Background = _filteredTab ? accentBg : inactiveBg;
        TabFilteredBtn.Foreground = _filteredTab ? accent : inactiveText;
        TabFilteredBtn.BorderBrush = _filteredTab ? accent : inactiveBorder;
        RebuildVisibleRows();
    }

    private void ProtoPill_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string tag) return;
        _protoFilter = tag;
        var accent = UiFactory.Res("AccentBrush", "#00BFA5");
        PillTcp.BorderBrush = tag == "TCP" ? UiFactory.Res("ProtoTcpText", "#42A5F5") : Brushes.Transparent;
        PillUdp.BorderBrush = tag == "UDP" ? UiFactory.Res("ProtoUdpText", "#66BB6A") : Brushes.Transparent;
        PillBoth.BorderBrush = tag == "BOTH" ? accent : Brushes.Transparent;
        RebuildVisibleRows();
    }

    private void SearchBox_TextChanged(object? sender, TextChangedEventArgs e)
    {
        _search = SearchBox.Text ?? "";
        RebuildVisibleRows();
    }

    private void ClearRows_Click(object? sender, RoutedEventArgs e)
    {
        _rowsByIp.Clear();
        lock (_orderLock) _rowOrder.Clear();
        _visibleRows.Clear();
        Interlocked.Exchange(ref _totalPkts, 0);
        Interlocked.Exchange(ref _totalIn, 0);
        Interlocked.Exchange(ref _totalOut, 0);
        RefreshStats();
    }

    private async void OpenPcap_Click(object? sender, RoutedEventArgs e)
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Open PCAP File",
            AllowMultiple = false,
            FileTypeFilter = new[] { new FilePickerFileType("PCAP Files") { Patterns = new[] { "*.pcap", "*.cap" } } }
        });
        var file = files.FirstOrDefault();
        if (file == null) return;
        var path = file.TryGetLocalPath();
        if (string.IsNullOrEmpty(path)) return;
        StatusBarText.Text = $"Loading {Path.GetFileName(path)}...";
        var count = await _platform.Capture.OpenPcapAsync(path, OnPacketReceived);
        StatusBarText.Text = $"Loaded {count:N0} packet(s) from {Path.GetFileName(path)}.";
    }

    private async void ExportCsv_Click(object? sender, RoutedEventArgs e)
    {
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Export Capture to CSV",
            SuggestedFileName = $"rhinosniff-{DateTime.Now:yyyyMMdd-HHmmss}.csv",
            DefaultExtension = "csv"
        });
        var path = file?.TryGetLocalPath();
        if (string.IsNullOrEmpty(path)) return;
        CsvExporter.Export(path, _visibleRows);
        StatusBarText.Text = $"Exported {_visibleRows.Count} row(s) to {Path.GetFileName(path)}.";
    }

    private CaptureRow? SelectedRow => MainGrid.SelectedItem as CaptureRow;

    private async void CtxCopyIp_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is { } row && Clipboard != null)
        {
            await Clipboard.SetTextAsync(row.IpAddress);
            StatusBarText.Text = $"Copied {row.IpAddress}";
        }
    }

    private string ResolveLabel(string ip)
    {
        if (!_settings.Current.EnableLabels) return "";
        var stored = _storage.GetAll().FirstOrDefault(e => e.Ip.Equals(ip, StringComparison.OrdinalIgnoreCase))?.Comment;
        if (!string.IsNullOrWhiteSpace(stored)) return stored;
        return _settings.Current.Labels.FirstOrDefault(l => l.Ip.Equals(ip, StringComparison.OrdinalIgnoreCase))?.Text ?? "";
    }

    private void SyncLabelsToRows()
    {
        foreach (var r in _rowsByIp.Values)
            r.Label = ResolveLabel(r.IpAddress);
        _dirty = true;
    }

    private void ApplyDisplaySettings()
    {
        if (MainGrid.Columns.Count > 0)
            MainGrid.Columns[0].IsVisible = _settings.Current.ShowFlags;
        SyncLabelsToRows();
        RefreshStats();
    }

    private async void CtxCopyDetails_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is { } r && Clipboard != null)
        {
            var text = $"{r.IpAddress} | Ports: {r.PortsText} | {r.Country} {r.City} {r.Region} | {r.Isp} | {r.Protocol} | {r.Packets} pkts | In {r.DataInText} / Out {r.DataOutText}";
            await Clipboard.SetTextAsync(text);
            StatusBarText.Text = $"Copied details for {r.IpAddress}";
        }
    }

    private async void CtxSetLabel_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is not { } row) return;
        var input = new TextBox { Text = row.Label, Watermark = "Label for " + row.IpAddress };
        var okBtn = new Button { Content = "Save" };
        okBtn.Classes.Add("rs-primary");
        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Classes.Add("ghost");
        var panel = new StackPanel
        {
            Margin = new Thickness(16),
            Spacing = 10,
            Children =
            {
                new TextBlock { Text = $"Set label for {row.IpAddress}", FontWeight = FontWeight.SemiBold },
                input,
                new StackPanel { Orientation = global::Avalonia.Layout.Orientation.Horizontal, Spacing = 8, HorizontalAlignment = global::Avalonia.Layout.HorizontalAlignment.Right, Children = { cancelBtn, okBtn } }
            }
        };
        var dlg = new Window
        {
            Title = "Set Label",
            Width = 340,
            Height = 150,
            CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = Views.UiFactory.Res("AppBg", "#0A0A14"),
            Content = panel
        };
        BreathingBorderManager.Register(dlg);
        string? result = null;
        okBtn.Click += (_, _) => { result = input.Text ?? ""; dlg.Close(); };
        cancelBtn.Click += (_, _) => dlg.Close();
        await dlg.ShowDialog(this);
        if (result == null) return;
        row.Label = result.Trim();
        _settings.Current.Labels.RemoveAll(l => l.Ip.Equals(row.IpAddress, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrEmpty(row.Label))
        {
            _settings.Current.Labels.Add(new LabelEntry { Ip = row.IpAddress, Text = row.Label });
            _storage.AddOrUpdate(row.IpAddress, row.Label);
        }
        else if (_storage.GetAll().Any(e => e.Ip.Equals(row.IpAddress, StringComparison.OrdinalIgnoreCase)))
        {
            _storage.AddOrUpdate(row.IpAddress, "");
        }
        _settings.Save();
        StatusBarText.Text = $"Updated label for {row.IpAddress}";
    }

    private void CtxFocusDevice_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is not { } row) return;
        if (!_settings.Current.DeviceFilterIps.Contains(row.IpAddress, StringComparer.OrdinalIgnoreCase))
        {
            _settings.Current.DeviceFilterIps.Add(row.IpAddress);
            _settings.Save();
            StatusBarText.Text = $"Added {row.IpAddress} to Device Filters";
        }
    }

    private void CtxSaveIp_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is { } row)
        {
            var note = string.IsNullOrWhiteSpace(row.Label) ? row.Isp : row.Label;
            _storage.AddOrUpdate(row.IpAddress, note);
            if (_settings.Current.EnableLabels && string.IsNullOrWhiteSpace(row.Label))
                row.Label = note;
            StatusBarText.Text = $"Saved {row.IpAddress} to IP Storage";
        }
    }

    private void CtxGeoIp_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is not { } row) return;
        SetActiveNav(NavTools);
        NetworkPage.IsVisible = false;
        SubPageHost.IsVisible = true;
        _toolsView.OpenTool("geo", row.IpAddress);
        SubPageHost.Content = _toolsView;
    }

    private void CtxPing_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is not { } row) return;
        SetActiveNav(NavTools);
        NetworkPage.IsVisible = false;
        SubPageHost.IsVisible = true;
        _toolsView.OpenTool("ping", row.IpAddress);
        SubPageHost.Content = _toolsView;
    }

    private void CtxScan_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is not { } row) return;
        SetActiveNav(NavTools);
        NetworkPage.IsVisible = false;
        SubPageHost.IsVisible = true;
        _toolsView.OpenTool("scan", row.IpAddress);
        SubPageHost.Content = _toolsView;
    }

    private void CtxHideIsp_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is not { } row || string.IsNullOrWhiteSpace(row.Isp)) return;
        if (!_settings.Current.HiddenIsps.Contains(row.Isp, StringComparer.OrdinalIgnoreCase))
        {
            _settings.Current.HiddenIsps.Add(row.Isp);
            _settings.Save();
            RebuildVisibleRows();
            StatusBarText.Text = $"Hidden ISP: {row.Isp}";
        }
    }

    private void CtxRemove_Click(object? sender, RoutedEventArgs e)
    {
        if (SelectedRow is not { } row) return;
        _rowsByIp.TryRemove(row.IpAddress, out _);
        lock (_orderLock) _rowOrder.Remove(row);
        _visibleRows.Remove(row);
        RefreshStats();
    }
}
