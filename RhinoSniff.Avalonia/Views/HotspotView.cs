using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Avalonia.Views;

public sealed class HotspotView : UserControl
{
    private readonly IHotspotProvider _hotspot;
    private readonly ObservableCollection<SharedAdapterInfo> _adapters = new();
    private readonly Action<string>? _notify;

    private Border? _statePill;
    private Ellipse? _stateDot;
    private TextBlock? _stateText;
    private Border? _unsupportedBanner;
    private TextBlock? _unsupportedText;
    private TextBlock? _currentSsidText;
    private TextBlock? _clientCountText;
    private TextBox? _ssidInput;
    private TextBox? _passInput;
    private TextBox? _ifaceInput;
    private Button? _eyeBtn;
    private Button? _toggleBtn;
    private ComboBox? _publicCombo;
    private ComboBox? _privateCombo;
    private TextBlock? _statusLine;

    private bool _passVisible;
    private bool _isRunning;
    private bool _isSupported;

    public HotspotView(IHotspotProvider hotspot, Action<string>? notify = null)
    {
        _hotspot = hotspot;
        _notify = notify;
        Build();
        _ = RefreshAllAsync();
    }

    private void Build()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,*") };

        var header = new Border
        {
            Background = UiFactory.Res("AppBg", "#0A0A14"),
            BorderBrush = UiFactory.Res("Divider", "#1A1A28"),
            BorderThickness = new Thickness(0, 0, 0, 1),
            Padding = new Thickness(18, 12)
        };
        var hGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,Auto,*,Auto") };
        hGrid.Children.Add(new TextBlock
        {
            Text = "Hotspot",
            FontSize = 15,
            FontWeight = FontWeight.SemiBold,
            Foreground = UiFactory.Res("TextPrimary", "#FFFFFF"),
            VerticalAlignment = VerticalAlignment.Center
        });

        _stateDot = new Ellipse { Width = 6, Height = 6, VerticalAlignment = VerticalAlignment.Center, Fill = SolidColorBrush.Parse("#DC2626") };
        _stateText = new TextBlock { Text = "OFF", FontSize = 9.5, FontWeight = FontWeight.Bold, Foreground = SolidColorBrush.Parse("#DC2626"), VerticalAlignment = VerticalAlignment.Center };
        _statePill = new Border
        {
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(8, 2),
            Margin = new Thickness(10, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Background = new SolidColorBrush(Color.FromArgb(32, 0xDC, 0x26, 0x26)),
            Child = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 5, Children = { _stateDot, _stateText } }
        };
        Grid.SetColumn(_statePill, 1);
        hGrid.Children.Add(_statePill);

        var guideBtn = new Button { Content = "Setup Guide", Padding = new Thickness(10, 5), FontSize = 11 };
        guideBtn.Classes.Add("ghost");
        guideBtn.Click += async (_, _) => await ShowSetupGuideAsync();
        Grid.SetColumn(guideBtn, 3);
        hGrid.Children.Add(guideBtn);
        header.Child = hGrid;
        root.Children.Add(header);

        var body = new StackPanel { Spacing = 14, Margin = new Thickness(18, 16, 18, 22) };

        _unsupportedText = new TextBlock
        {
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Foreground = UiFactory.Res("TextPrimary", "#FFFFFF"),
            VerticalAlignment = VerticalAlignment.Center
        };
        _unsupportedBanner = new Border
        {
            IsVisible = false,
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(12, 10),
            Background = UiFactory.Res("InputBg", "#1A1A28"),
            BorderBrush = UiFactory.Res("StatusWarning", "#EAB308"),
            BorderThickness = new Thickness(1),
            Child = _unsupportedText
        };
        body.Children.Add(_unsupportedBanner);

        var twoCol = new Grid { ColumnDefinitions = new ColumnDefinitions("*,14,*") };

        var leftStack = new StackPanel { Spacing = 8 };
        leftStack.Children.Add(new TextBlock { Text = "Mobile Hotspot", FontSize = 13.5, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") });
        leftStack.Children.Add(new TextBlock
        {
            Text = "Shares your current internet connection over Wi-Fi via the system hotspot service.",
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
            Foreground = UiFactory.Res("TextMuted", "#9CA3AF")
        });

        var statsGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), Margin = new Thickness(0, 4, 0, 4) };
        _currentSsidText = new TextBlock { Text = "—", FontSize = 13, FontFamily = new FontFamily("monospace"), Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") };
        _clientCountText = new TextBlock { Text = "0", FontSize = 13, FontFamily = new FontFamily("monospace"), Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") };
        statsGrid.Children.Add(new StackPanel { Spacing = 2, Children = { UiFactory.FieldLabel("SSID"), _currentSsidText } });
        var cPanel = new StackPanel { Spacing = 2, Children = { UiFactory.FieldLabel("CLIENTS"), _clientCountText } };
        Grid.SetColumn(cPanel, 1);
        statsGrid.Children.Add(cPanel);
        leftStack.Children.Add(statsGrid);

        leftStack.Children.Add(UiFactory.FieldLabel("Hotspot name (SSID)"));
        _ssidInput = new TextBox { Watermark = "RhinoSniff-AP" };
        leftStack.Children.Add(_ssidInput);

        leftStack.Children.Add(UiFactory.FieldLabel("Password (WPA2, 8+ chars)"));
        var passRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
        _passInput = new TextBox { Watermark = "At least 8 characters", PasswordChar = '•' };
        _eyeBtn = new Button { Content = "Show", Margin = new Thickness(6, 0, 0, 0), Padding = new Thickness(10, 5), FontSize = 11 };
        _eyeBtn.Classes.Add("ghost");
        _eyeBtn.Click += (_, _) =>
        {
            _passVisible = !_passVisible;
            if (_passInput != null) _passInput.PasswordChar = _passVisible ? '\0' : '•';
            if (_eyeBtn != null) _eyeBtn.Content = _passVisible ? "Hide" : "Show";
        };
        passRow.Children.Add(_passInput);
        Grid.SetColumn(_eyeBtn, 1);
        passRow.Children.Add(_eyeBtn);
        leftStack.Children.Add(passRow);

        if (!OperatingSystem.IsWindows()) { leftStack.Children.Add(UiFactory.FieldLabel("Wi-Fi interface (optional)")); _ifaceInput = new TextBox { Watermark = "e.g. wlan0" }; leftStack.Children.Add(_ifaceInput); }

        var leftBtns = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
        var saveBtn = new Button { Content = "Save", Margin = new Thickness(0, 0, 8, 4), Padding = new Thickness(14, 6) };
        saveBtn.Classes.Add("ghost");
        saveBtn.Click += async (_, _) => await SaveConfigAsync();
        _toggleBtn = new Button { Content = "Start Hotspot", Margin = new Thickness(0, 0, 0, 4), Padding = new Thickness(14, 6) };
        _toggleBtn.Classes.Add("rs-primary");
        _toggleBtn.Click += async (_, _) => await ToggleHotspotAsync();
        leftBtns.Children.Add(saveBtn);
        leftBtns.Children.Add(_toggleBtn);
        leftStack.Children.Add(leftBtns);
        twoCol.Children.Add(UiFactory.Card(leftStack, new Thickness(16)));

        var rightStack = new StackPanel { Spacing = 8 };
        rightStack.Children.Add(new TextBlock { Text = "Internet Sharing (ICS)", FontSize = 13.5, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") });
        rightStack.Children.Add(new TextBlock
        {
            Text = "Share one adapter's internet with another. Good for routing a console or second PC through this machine.",
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
            Foreground = UiFactory.Res("TextMuted", "#9CA3AF")
        });

        rightStack.Children.Add(UiFactory.FieldLabel("PUBLIC (internet source)"));
        _publicCombo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
        rightStack.Children.Add(_publicCombo);

        rightStack.Children.Add(UiFactory.FieldLabel("PRIVATE (client)"));
        _privateCombo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
        rightStack.Children.Add(_privateCombo);

        var rightBtns = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
        var enableBtn = new Button { Content = "Enable Sharing", Margin = new Thickness(0, 0, 8, 4), Padding = new Thickness(14, 6) };
        enableBtn.Classes.Add("rs-primary");
        enableBtn.Click += async (_, _) => await EnableIcsAsync();
        var disableBtn = new Button { Content = "Disable All", Margin = new Thickness(0, 0, 8, 4), Padding = new Thickness(12, 6) };
        disableBtn.Classes.Add("ghost");
        disableBtn.Foreground = UiFactory.Res("StatusDanger", "#DC2626");
        disableBtn.Click += async (_, _) => await DisableIcsAsync();
        var refreshBtn = new Button { Content = "Refresh", Margin = new Thickness(0, 0, 0, 4), Padding = new Thickness(10, 6) };
        refreshBtn.Classes.Add("ghost");
        refreshBtn.Click += async (_, _) => await RefreshAllAsync();
        rightBtns.Children.Add(enableBtn);
        rightBtns.Children.Add(disableBtn);
        rightBtns.Children.Add(refreshBtn);
        rightStack.Children.Add(rightBtns);

        _statusLine = new TextBlock { Text = "Checking...", FontSize = 11.5, TextWrapping = TextWrapping.Wrap, Foreground = UiFactory.Res("TextSecondary", "#D1D5DB"), Margin = new Thickness(0, 6, 0, 0) };
        rightStack.Children.Add(_statusLine);

        var rightCard = UiFactory.Card(rightStack, new Thickness(16));
        Grid.SetColumn(rightCard, 2);
        twoCol.Children.Add(rightCard);

        body.Children.Add(twoCol);

        var tableStack = new StackPanel { Spacing = 8 };
        tableStack.Children.Add(new TextBlock { Text = "Adapters", FontSize = 13.5, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") });
        var grid = new DataGrid
        {
            AutoGenerateColumns = false,
            IsReadOnly = true,
            ItemsSource = _adapters,
            MaxHeight = 260,
            BorderThickness = new Thickness(1),
            BorderBrush = UiFactory.Res("CardBorder", "#2A2A35")
        };
        grid.Columns.Add(new DataGridTextColumn { Header = "NAME", Binding = new global::Avalonia.Data.Binding("Name"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        grid.Columns.Add(new DataGridTextColumn { Header = "DEVICE", Binding = new global::Avalonia.Data.Binding("Description"), Width = new DataGridLength(1.4, DataGridLengthUnitType.Star) });
        grid.Columns.Add(new DataGridTextColumn { Header = "ROLE", Binding = new global::Avalonia.Data.Binding("RoleDisplay"), Width = new DataGridLength(110) });
        grid.Columns.Add(new DataGridTextColumn { Header = "STATUS", Binding = new global::Avalonia.Data.Binding("StatusDisplay"), Width = new DataGridLength(110) });
        tableStack.Children.Add(grid);
        body.Children.Add(UiFactory.Card(tableStack, new Thickness(16)));

        var scroller = new ScrollViewer { Content = body };
        Grid.SetRow(scroller, 1);
        root.Children.Add(scroller);
        Content = root;
    }

    private async Task RefreshAllAsync()
    {
        var st = await _hotspot.GetStatusAsync();
        var list = await _hotspot.ListAdaptersAsync();
        Dispatcher.UIThread.Post(() =>
        {
            ApplyStatus(st);
            ApplyAdapters(list);
        });
    }

    private void ApplyStatus(HotspotStatus st)
    {
        _isSupported = st.IsSupported;
        _isRunning = st.IsRunning;

        if (_unsupportedBanner != null && _unsupportedText != null)
        {
            _unsupportedBanner.IsVisible = !st.IsSupported;
            _unsupportedText.Text = string.IsNullOrWhiteSpace(st.Message) ? "Mobile Hotspot is not available on this system." : st.Message;
        }
        if (_currentSsidText != null) _currentSsidText.Text = string.IsNullOrWhiteSpace(st.Ssid) ? "—" : st.Ssid;
        if (_clientCountText != null) _clientCountText.Text = st.ConnectedClients.ToString();
        if (_ssidInput != null && string.IsNullOrEmpty(_ssidInput.Text) && !string.IsNullOrEmpty(st.Ssid)) _ssidInput.Text = st.Ssid;
        if (_passInput != null && string.IsNullOrEmpty(_passInput.Text) && !string.IsNullOrEmpty(st.Passphrase)) _passInput.Text = st.Passphrase;
        if (_ifaceInput != null && string.IsNullOrEmpty(_ifaceInput.Text) && !string.IsNullOrEmpty(st.InterfaceName)) _ifaceInput.Text = st.InterfaceName;
        if (_statusLine != null) _statusLine.Text = st.Message;

        if (_statePill != null && _stateDot != null && _stateText != null)
        {
            var col = st.IsRunning ? Color.Parse("#22C55E") : Color.Parse("#DC2626");
            _statePill.Background = new SolidColorBrush(Color.FromArgb(36, col.R, col.G, col.B));
            _stateDot.Fill = new SolidColorBrush(col);
            _stateText.Foreground = new SolidColorBrush(col);
            _stateText.Text = st.IsRunning ? "ON" : "OFF";
        }
        if (_toggleBtn != null)
            _toggleBtn.Content = st.IsRunning ? "Stop Hotspot" : "Start Hotspot";
    }

    private void ApplyAdapters(IReadOnlyList<SharedAdapterInfo> list)
    {
        var priorPub = (_publicCombo?.SelectedItem as SharedAdapterInfo)?.Id;
        var priorPrv = (_privateCombo?.SelectedItem as SharedAdapterInfo)?.Id;
        var curPub = list.FirstOrDefault(a => a.SharingEnabled && a.SharingRole == 0)?.Id;
        var curPrv = list.FirstOrDefault(a => a.SharingEnabled && a.SharingRole == 1)?.Id;

        _adapters.Clear();
        foreach (var a in list) _adapters.Add(a);

        var items = list.ToList();
        if (_publicCombo != null)
        {
            _publicCombo.ItemsSource = items;
            _publicCombo.SelectedItem = items.FirstOrDefault(x => x.Id == (priorPub ?? curPub)) ?? items.FirstOrDefault(x => x.IsActive);
        }
        if (OperatingSystem.IsWindows() && items.Count == 0 && _statusLine != null && !(_statusLine.Text ?? "").Contains("ICS", StringComparison.OrdinalIgnoreCase)) _statusLine.Text = (string.IsNullOrWhiteSpace(_statusLine.Text) ? "" : _statusLine.Text + "  ") + "Run as Administrator to load ICS adapters.";
        if (_privateCombo != null)
        {
            _privateCombo.ItemsSource = items;
            _privateCombo.SelectedItem = items.FirstOrDefault(x => x.Id == (priorPrv ?? curPrv)) ?? items.FirstOrDefault(x => x.Id != (_publicCombo?.SelectedItem as SharedAdapterInfo)?.Id);
        }
    }

    private async Task SaveConfigAsync()
    {
        var ssid = (_ssidInput?.Text ?? "").Trim();
        var pass = _passInput?.Text ?? "";
        var res = await _hotspot.ConfigureAsync(ssid, pass, _ifaceInput?.Text?.Trim());
        Report(res.Message);
        await RefreshAllAsync();
    }

    private async Task ToggleHotspotAsync()
    {
        if (_isRunning)
        {
            var res = await _hotspot.StopAsync();
            Report(res.Message);
        }
        else
        {
            if (!_isSupported)
            {
                Report("Mobile Hotspot unavailable on this machine.");
                return;
            }
            var ssid = (_ssidInput?.Text ?? "").Trim();
            var pass = _passInput?.Text ?? "";
            var res = await _hotspot.StartAsync(ssid, pass, _ifaceInput?.Text?.Trim());
            Report(res.Message);
        }
        await RefreshAllAsync();
    }

    private async Task EnableIcsAsync()
    {
        var pub = (_publicCombo?.SelectedItem as SharedAdapterInfo)?.Id;
        var prv = (_privateCombo?.SelectedItem as SharedAdapterInfo)?.Id;
        if (string.IsNullOrEmpty(pub) || string.IsNullOrEmpty(prv))
        {
            Report("Pick both a public and a private adapter.");
            return;
        }
        var (_, msg) = await _hotspot.EnableSharingAsync(pub, prv);
        Report(msg);
        await RefreshAllAsync();
    }

    private async Task DisableIcsAsync()
    {
        var (_, msg) = await _hotspot.DisableSharingAsync();
        Report(msg);
        await RefreshAllAsync();
    }

    private void Report(string msg)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (_statusLine != null) _statusLine.Text = msg;
            _notify?.Invoke(msg);
        });
    }

    private async Task ShowSetupGuideAsync()
    {
        var owner = TopLevel.GetTopLevel(this) as Window;
        var text =
            "HOTSPOT SETUP\n" +
            "=============\n\n" +
            "Wi-Fi Hotspot\n" +
            "  1. Connect this machine to the internet (Ethernet, Wi-Fi, or VPN).\n" +
            "  2. Set an SSID and password (8+ chars) on the left card.\n" +
            "  3. Click Start Hotspot.\n" +
            "  4. Join your console or second device to the new SSID.\n" +
            "  5. Capture its traffic on your internet-facing adapter in Network Monitor.\n\n" +
            "Ethernet Bridge (ICS)\n" +
            "  1. Plug the client device into a spare NIC on this machine.\n" +
            "  2. Select the internet-facing adapter as PUBLIC and the client NIC as PRIVATE.\n" +
            "  3. Click Enable Sharing.\n" +
            "  4. On Linux this uses NetworkManager ipv4.method=shared (DHCP + NAT).\n" +
            "     On Windows this uses ICS (192.168.137.x).\n\n" +
            "Notes\n" +
            "  - Windows uses built-in Mobile Hotspot (WinRT); Linux uses nmcli/iw AP mode.\n" +
            "  - When using a VPN as the public side, client traffic is tunneled through it.";

        var closeBtn = new Button { Content = "Close", HorizontalAlignment = HorizontalAlignment.Right };
        closeBtn.Classes.Add("rs-primary");
        var dlg = new Window
        {
            Title = "Hotspot Setup Guide",
            Width = 540,
            Height = 400,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = UiFactory.Res("AppBg", "#0A0A14"),
            Content = new Grid
            {
                Margin = new Thickness(18),
                RowDefinitions = new RowDefinitions("*,Auto"),
                Children =
                {
                    new ScrollViewer
                    {
                        Content = new TextBlock
                        {
                            Text = text,
                            FontFamily = new FontFamily("monospace"),
                            FontSize = 11.5,
                            TextWrapping = TextWrapping.Wrap,
                            Foreground = UiFactory.Res("TextSecondary", "#D1D5DB")
                        }
                    },
                    closeBtn
                }
            }
        };
        Grid.SetRow(closeBtn, 1);
        closeBtn.Margin = new Thickness(0, 12, 0, 0);
        closeBtn.Click += (_, _) => dlg.Close();
        if (owner != null) await dlg.ShowDialog(owner);
        else dlg.Show();
    }
}
