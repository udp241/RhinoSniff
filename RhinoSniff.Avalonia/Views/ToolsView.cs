using Avalonia.Controls.Primitives;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Avalonia.Views;

public sealed class ToolsView : UserControl
{
    private readonly IPlatformToolsProvider _tools;
    private readonly GeoIpService _geo;
    private string _tab = "geo";
    private string _prefill = "";
    private int _prefillPort;
    private PingMode _prefillPingMode = PingMode.Icmp;
    private CancellationTokenSource? _pingCts;
    private CancellationTokenSource? _scanCts;
    private CancellationTokenSource? _traceCts;
    private CancellationTokenSource? _pktCts;

    public ToolsView(IPlatformToolsProvider tools, GeoIpService geo)
    {
        _tools = tools;
        _geo = geo;
        Margin = new Thickness(18, 16);
        Rebuild();
    }

    public void OpenTool(string tab, string? target = null, int port = 0, PingMode? pingMode = null)
    {
        _pingCts?.Cancel();
        _scanCts?.Cancel();
        _traceCts?.Cancel();
        _pktCts?.Cancel();
        _tab = tab;
        if (!string.IsNullOrWhiteSpace(target)) _prefill = target;
        if (port > 0) _prefillPort = port;
        if (pingMode.HasValue) _prefillPingMode = pingMode.Value;
        Rebuild();
    }

    private void Rebuild()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*") };
        root.Children.Add(UiFactory.PageHeader("Tools", "GeoIP lookup, ICMP/TCP/UDP ping, port scanner, traceroute, packet tester, and adapter details."));

        var tabs = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
        void AddTab(string id, string label)
        {
            var b = UiFactory.PillButton(label, _tab == id, () => OpenTool(id));
            b.Margin = new Thickness(0, 0, 6, 4);
            tabs.Children.Add(b);
        }
        AddTab("geo", "GeoIP Lookup");
        AddTab("ping", "Ping Tool");
        AddTab("scan", "Port Scanner");
        AddTab("trace", "Traceroute");
        AddTab("pkt", "Packet Tester");
        AddTab("adapters", "Adapter Info");
        Grid.SetRow(tabs, 1);
        root.Children.Add(tabs);

        Control body = _tab switch
        {
            "ping" => BuildPingTab(),
            "scan" => BuildScanTab(),
            "trace" => BuildTraceTab(),
            "pkt" => BuildPacketTesterTab(),
            "adapters" => BuildAdaptersTab(),
            _ => BuildGeoTab()
        };
        Grid.SetRow(body, 2);
        root.Children.Add(body);
        Content = root;
    }

    private static Control StatTile(string label, TextBlock valueText) =>
        UiFactory.Card(new StackPanel
        {
            Spacing = 2,
            MinWidth = 92,
            Children =
            {
                new TextBlock { Text = label, FontSize = 9.5, FontWeight = FontWeight.Bold, Foreground = UiFactory.Res("TextFaint", "#6B7280") },
                valueText
            }
        }, new Thickness(12, 8));

    private static Control GeoField(string label, out TextBlock valueBlock)
    {
        valueBlock = new TextBlock { Text = "—", FontSize = 12, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF"), TextWrapping = TextWrapping.Wrap };
        return UiFactory.Card(new StackPanel
        {
            Spacing = 2,
            Children =
            {
                new TextBlock { Text = label, FontSize = 9.5, FontWeight = FontWeight.Bold, Foreground = UiFactory.Res("TextFaint", "#6B7280") },
                valueBlock
            }
        }, new Thickness(10, 8));
    }

    private static Border FlagBadge(string text, out Border pillRef, out TextBlock labelRef)
    {
        labelRef = new TextBlock { Text = $"{text}: —", FontSize = 10, FontWeight = FontWeight.Bold, Foreground = UiFactory.Res("TextFaint", "#6B7280") };
        pillRef = new Border
        {
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(9, 3),
            Background = UiFactory.Res("InputBg", "#1A1A28"),
            BorderBrush = UiFactory.Res("CardBorder", "#2A2A35"),
            BorderThickness = new Thickness(1),
            Child = labelRef
        };
        return pillRef;
    }

    private static void SetFlagBadge(Border pill, TextBlock label, string name, bool value)
    {
        var col = value ? Color.Parse("#EAB308") : Color.Parse("#22C55E");
        pill.Background = new SolidColorBrush(Color.FromArgb(30, col.R, col.G, col.B));
        pill.BorderBrush = new SolidColorBrush(col);
        label.Foreground = new SolidColorBrush(col);
        label.Text = $"{name}: {(value ? "YES" : "NO")}";
    }

    private Control BuildGeoTab()
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 820, HorizontalAlignment = HorizontalAlignment.Left };
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var box = new TextBox { Watermark = "IP address, hostname, or URL (e.g. 8.8.8.8)", Width = 340, Text = _prefill };
        var go = new Button { Content = "Lookup" };
        go.Classes.Add("rs-primary");
        var dnsBtn = new Button { Content = "DNS" };
        dnsBtn.Classes.Add("ghost");
        var copyBtn = new Button { Content = "Copy" };
        copyBtn.Classes.Add("ghost");

        var errorText = new TextBlock { FontSize = 11.5, Foreground = UiFactory.Res("StatusDanger", "#DC2626"), IsVisible = false };
        var resultIp = new TextBlock { Text = "—", FontSize = 16, FontWeight = FontWeight.SemiBold, FontFamily = new FontFamily("monospace"), Foreground = UiFactory.Res("AccentBrush", "#00BFA5") };

        FlagBadge("PROXY", out var proxyPill, out var proxyTxt);
        FlagBadge("HOSTING", out var hostPill, out var hostTxt);
        FlagBadge("MOBILE", out var mobPill, out var mobTxt);

        var headerCard = UiFactory.Card(new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,Auto"),
            Children =
            {
                resultIp,
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Children = { proxyPill, hostPill, mobPill } }
            }
        }, new Thickness(14, 10));
        Grid.SetColumn(((Grid)headerCard.Child!).Children[1], 1);

        var fields = new UniformGrid { Columns = 3, Margin = new Thickness(0, 2, 0, 0) };
        Control Wrap(Control c) { c.Margin = new Thickness(0, 0, 8, 8); return c; }
        fields.Children.Add(Wrap(GeoField("COUNTRY", out var countryTxt)));
        fields.Children.Add(Wrap(GeoField("REGION", out var regionTxt)));
        fields.Children.Add(Wrap(GeoField("CITY", out var cityTxt)));
        fields.Children.Add(Wrap(GeoField("ZIP", out var zipTxt)));
        fields.Children.Add(Wrap(GeoField("LATITUDE", out var latTxt)));
        fields.Children.Add(Wrap(GeoField("LONGITUDE", out var lonTxt)));
        fields.Children.Add(Wrap(GeoField("TIMEZONE", out var tzTxt)));
        fields.Children.Add(Wrap(GeoField("CONTINENT", out var contTxt)));
        fields.Children.Add(Wrap(GeoField("ASN", out var asnTxt)));
        fields.Children.Add(Wrap(GeoField("ISP", out var ispTxt)));
        fields.Children.Add(Wrap(GeoField("ORGANIZATION", out var orgTxt)));
        fields.Children.Add(Wrap(GeoField("HOSTNAME", out var hostNameTxt)));

        var dnsOut = new TextBlock { FontFamily = new FontFamily("monospace"), FontSize = 11.5, TextWrapping = TextWrapping.Wrap, Foreground = UiFactory.Res("TextSecondary", "#D1D5DB"), IsVisible = false };
        GeolocationResponse? lastRes = null;

        async Task RunGeo()
        {
            errorText.IsVisible = false;
            dnsOut.IsVisible = false;
            resultIp.Text = "Looking up...";
            var res = await _geo.LookupDirectAsync(box.Text ?? "");
            lastRes = res;
            if (res == null)
            {
                resultIp.Text = "—";
                errorText.Text = "Lookup failed or returned no data.";
                errorText.IsVisible = true;
                return;
            }
            resultIp.Text = string.IsNullOrWhiteSpace(res.Query) ? (box.Text ?? "—") : res.Query;
            countryTxt.Text = $"{res.Country} ({res.CountryCode})".Trim();
            regionTxt.Text = string.IsNullOrWhiteSpace(res.Region) ? "—" : res.Region;
            cityTxt.Text = string.IsNullOrWhiteSpace(res.City) ? "—" : res.City;
            zipTxt.Text = string.IsNullOrWhiteSpace(res.Zip) ? "—" : res.Zip;
            latTxt.Text = string.IsNullOrWhiteSpace(res.Latitude) ? "—" : res.Latitude;
            lonTxt.Text = string.IsNullOrWhiteSpace(res.Longitude) ? "—" : res.Longitude;
            tzTxt.Text = string.IsNullOrWhiteSpace(res.Timezone) ? "—" : res.Timezone;
            contTxt.Text = string.IsNullOrWhiteSpace(res.Continent) ? "—" : res.Continent;
            asnTxt.Text = string.IsNullOrWhiteSpace(res.Asn) ? "—" : res.Asn;
            ispTxt.Text = string.IsNullOrWhiteSpace(res.Isp) ? "—" : res.Isp;
            orgTxt.Text = string.IsNullOrWhiteSpace(res.Organization) ? "—" : res.Organization;
            hostNameTxt.Text = string.IsNullOrWhiteSpace(res.Hostname) ? "—" : res.Hostname;
            SetFlagBadge(proxyPill, proxyTxt, "PROXY", res.IsProxy);
            SetFlagBadge(hostPill, hostTxt, "HOSTING", res.IsHosting);
            SetFlagBadge(mobPill, mobTxt, "MOBILE", res.IsHotspot);
        }

        go.Click += async (_, _) => await RunGeo();
        box.KeyDown += async (_, e) => { if (e.Key == global::Avalonia.Input.Key.Enter) await RunGeo(); };
        dnsBtn.Click += async (_, _) =>
        {
            dnsOut.Text = await _tools.DnsLookupAsync(box.Text ?? "");
            dnsOut.IsVisible = true;
        };
        copyBtn.Click += async (_, _) =>
        {
            if (lastRes == null || TopLevel.GetTopLevel(this)?.Clipboard is not { } cb) return;
            await cb.SetTextAsync($"{lastRes.Query} | {lastRes.City}, {lastRes.Region}, {lastRes.Country} | ISP: {lastRes.Isp} | Org: {lastRes.Organization} | ASN: {lastRes.Asn}");
        };

        row.Children.Add(box);
        row.Children.Add(go);
        row.Children.Add(dnsBtn);
        row.Children.Add(copyBtn);
        panel.Children.Add(row);
        panel.Children.Add(errorText);
        panel.Children.Add(headerCard);
        panel.Children.Add(fields);
        panel.Children.Add(dnsOut);
        if (!string.IsNullOrWhiteSpace(_prefill)) _ = RunGeo();
        return new ScrollViewer { Content = panel };
    }

    private Control BuildPingTab()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,Auto,*"), MaxWidth = 840, HorizontalAlignment = HorizontalAlignment.Left };
        var cfg = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
        var mode = new ComboBox { ItemsSource = Enum.GetValues<PingMode>(), SelectedItem = _prefillPingMode, Width = 90, Margin = new Thickness(0, 0, 8, 6) };
        var target = new TextBox { Watermark = "Target IP or host", Width = 200, Text = _prefill, Margin = new Thickness(0, 0, 8, 6) };
        var port = new TextBox { Watermark = "Port", Text = _prefillPort > 0 ? _prefillPort.ToString() : "80", Width = 68, Margin = new Thickness(0, 0, 8, 6) };
        var count = new TextBox { Watermark = "Count", Text = "4", Width = 64, Margin = new Thickness(0, 0, 8, 6) };
        var timeout = new TextBox { Watermark = "Timeout", Text = "1000", Width = 74, Margin = new Thickness(0, 0, 8, 6) };
        var interval = new TextBox { Watermark = "Interval", Text = "1000", Width = 74, Margin = new Thickness(0, 0, 8, 6) };
        var payloadSize = new TextBox { Watermark = "Bytes", Text = "32", Width = 64, Margin = new Thickness(0, 0, 8, 6) };

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 0, 0, 10) };
        var start = new Button { Content = "Start" };
        start.Classes.Add("rs-primary");
        var stop = new Button { Content = "Stop" };
        stop.Classes.Add("ghost");
        var clear = new Button { Content = "Clear Log" };
        clear.Classes.Add("ghost");
        var statusLine = new TextBlock { Text = "", VerticalAlignment = VerticalAlignment.Center, FontSize = 11.5, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") };
        actions.Children.Add(start);
        actions.Children.Add(stop);
        actions.Children.Add(clear);
        actions.Children.Add(statusLine);

        var sentTxt = new TextBlock { Text = "0", FontSize = 14, FontWeight = FontWeight.SemiBold };
        var okTxt = new TextBlock { Text = "0", FontSize = 14, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("StatusSuccess", "#22C55E") };
        var lostTxt = new TextBlock { Text = "0", FontSize = 14, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("StatusDanger", "#DC2626") };
        var avgTxt = new TextBlock { Text = "—", FontSize = 14, FontWeight = FontWeight.SemiBold };
        var lossTxt = new TextBlock { Text = "0%", FontSize = 14, FontWeight = FontWeight.SemiBold };
        var statsRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 0, 0, 10) };
        statsRow.Children.Add(StatTile("SENT", sentTxt));
        statsRow.Children.Add(StatTile("REPLIED", okTxt));
        statsRow.Children.Add(StatTile("LOST", lostTxt));
        statsRow.Children.Add(StatTile("AVG (ms)", avgTxt));
        statsRow.Children.Add(StatTile("LOSS", lossTxt));

        var log = new TextBox { IsReadOnly = true, AcceptsReturn = true, FontFamily = new FontFamily("monospace"), FontSize = 11.5, MinHeight = 250 };

        start.Click += async (_, _) =>
        {
            _pingCts?.Cancel();
            _pingCts = new CancellationTokenSource();
            var ct = _pingCts.Token;
            int.TryParse(port.Text, out var p);
            int.TryParse(count.Text, out var c);
            int.TryParse(timeout.Text, out var to);
            int.TryParse(interval.Text, out var iv);
            int.TryParse(payloadSize.Text, out var sz);
            var m = (PingMode)(mode.SelectedItem ?? PingMode.Icmp);
            int sent = 0, replied = 0;
            long sumMs = 0;
            sentTxt.Text = "0"; okTxt.Text = "0"; lostTxt.Text = "0"; avgTxt.Text = "—"; lossTxt.Text = "0%";
            log.Text = $"Pinging {target.Text} ({m}, count={(c > 0 ? c : 4)}, timeout={(to > 0 ? to : 1000)}ms)...\n";
            statusLine.Text = "Running...";
            try
            {
                await foreach (var r in _tools.PingAsync(target.Text ?? "", m, p > 0 ? p : 80, c > 0 ? c : 4, to > 0 ? to : 1000, sz > 0 ? sz : 32, ct))
                {
                    sent++;
                    if (r.Success) { replied++; sumMs += r.ElapsedMs; }
                    var lost = sent - replied;
                    var avg = replied > 0 ? $"{sumMs / (double)replied:F1}" : "—";
                    var loss = sent > 0 ? $"{(lost * 100.0 / sent):F0}%" : "0%";
                    var line = r.Success
                        ? $"[{r.Sequence}] Reply from {r.Address}: time={r.ElapsedMs}ms{(r.Ttl > 0 ? $" TTL={r.Ttl}" : "")} ({r.Status})"
                        : $"[{r.Sequence}] {r.Address}: {r.Status}";
                    Dispatcher.UIThread.Post(() =>
                    {
                        log.Text += line + "\n";
                        sentTxt.Text = sent.ToString();
                        okTxt.Text = replied.ToString();
                        lostTxt.Text = lost.ToString();
                        avgTxt.Text = avg;
                        lossTxt.Text = loss;
                    });
                    if (iv > 0 && sent < (c > 0 ? c : 4))
                        await Task.Delay(Math.Clamp(iv, 50, 10000), ct);
                }
                Dispatcher.UIThread.Post(() => statusLine.Text = "Done.");
            }
            catch (OperationCanceledException)
            {
                Dispatcher.UIThread.Post(() => statusLine.Text = "Stopped.");
            }
        };
        stop.Click += (_, _) => _pingCts?.Cancel();
        clear.Click += (_, _) => log.Text = "";

        foreach (var ctrl in new Control[]
        {
            WrapLabeled("PROTOCOL", mode), WrapLabeled("TARGET", target), WrapLabeled("PORT", port),
            WrapLabeled("COUNT", count), WrapLabeled("TIMEOUT (ms)", timeout), WrapLabeled("INTERVAL (ms)", interval),
            WrapLabeled("PAYLOAD (B)", payloadSize)
        }) cfg.Children.Add(ctrl);

        root.Children.Add(cfg);
        Grid.SetRow(actions, 1);
        root.Children.Add(actions);
        Grid.SetRow(statsRow, 2);
        root.Children.Add(statsRow);
        Grid.SetRow(log, 3);
        root.Children.Add(log);
        return root;
    }

    private static Control WrapLabeled(string label, Control c) => new StackPanel
    {
        Spacing = 2,
        Margin = new Thickness(0, 0, 8, 4),
        Children = { new TextBlock { Text = label, FontSize = 9.5, FontWeight = FontWeight.Bold, Foreground = UiFactory.Res("TextFaint", "#6B7280") }, c }
    };

    private Control BuildScanTab()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,Auto,*") };
        var cfg = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
        var target = new TextBox { Watermark = "Target IP / host", Width = 200, Text = _prefill };
        var proto = new ComboBox { ItemsSource = Enum.GetValues<ScanProtocol>(), SelectedIndex = 0, Width = 80 };
        var startPort = new TextBox { Text = "1", Width = 72 };
        var endPort = new TextBox { Text = "1024", Width = 72 };
        var customPorts = new TextBox { Watermark = "Optional list (e.g. 22,80,443,3074)", Width = 220 };
        var threads = new TextBox { Text = "64", Width = 58 };
        var timeout = new TextBox { Text = "500", Width = 66 };

        var thRow = Stepper(threads, -16, 16, 1, 500);
        var toRow = Stepper(timeout, -100, 100, 50, 10000);

        cfg.Children.Add(WrapLabeled("TARGET", target));
        cfg.Children.Add(WrapLabeled("PROTO", proto));
        cfg.Children.Add(WrapLabeled("START PORT", startPort));
        cfg.Children.Add(WrapLabeled("END PORT", endPort));
        cfg.Children.Add(WrapLabeled("CUSTOM LIST", customPorts));
        cfg.Children.Add(WrapLabeled("THREADS", thRow));
        cfg.Children.Add(WrapLabeled("TIMEOUT (ms)", toRow));

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 0, 0, 10) };
        var runBtn = new Button { Content = "Start Scan" };
        runBtn.Classes.Add("rs-primary");
        var stopBtn = new Button { Content = "Stop Scan" };
        stopBtn.Classes.Add("ghost");
        var statusLine = new TextBlock { Text = "", VerticalAlignment = VerticalAlignment.Center, FontSize = 11.5, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") };
        actions.Children.Add(runBtn);
        actions.Children.Add(stopBtn);
        actions.Children.Add(statusLine);

        var cardProto = new TextBlock { Text = "TCP", FontSize = 14, FontWeight = FontWeight.SemiBold };
        var cardProg = new TextBlock { Text = "0/0", FontSize = 14, FontWeight = FontWeight.SemiBold };
        var cardDur = new TextBlock { Text = "—", FontSize = 14, FontWeight = FontWeight.SemiBold };
        var cardOpen = new TextBlock { Text = "0", FontSize = 14, FontWeight = FontWeight.SemiBold, Foreground = UiFactory.Res("StatusSuccess", "#22C55E") };
        var statsRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 0, 0, 10) };
        statsRow.Children.Add(StatTile("PROTOCOL", cardProto));
        statsRow.Children.Add(StatTile("PORTS", cardProg));
        statsRow.Children.Add(StatTile("DURATION", cardDur));
        statsRow.Children.Add(StatTile("OPEN PORTS", cardOpen));

        var results = new ObservableCollection<PortScanResult>();
        runBtn.Click += async (_, _) =>
        {
            _scanCts?.Cancel();
            _scanCts = new CancellationTokenSource();
            results.Clear();
            List<int> list;
            if (!string.IsNullOrWhiteSpace(customPorts.Text))
            {
                list = ParsePorts(customPorts.Text);
            }
            else
            {
                int.TryParse(startPort.Text, out var lo);
                int.TryParse(endPort.Text, out var hi);
                lo = Math.Clamp(lo > 0 ? lo : 1, 1, 65535);
                hi = Math.Clamp(hi > 0 ? hi : 1024, lo, 65535);
                list = Enumerable.Range(lo, hi - lo + 1).ToList();
            }
            int.TryParse(threads.Text, out var th);
            int.TryParse(timeout.Text, out var to);
            var sp = (ScanProtocol)(proto.SelectedItem ?? ScanProtocol.Tcp);
            cardProto.Text = sp.ToString().ToUpperInvariant();
            cardProg.Text = $"{list.Count}";
            cardOpen.Text = "0";
            statusLine.Text = $"Scanning {list.Count} ports...";
            var sw = Stopwatch.StartNew();
            try
            {
                await foreach (var r in _tools.PortScanAsync(target.Text ?? "", sp, list, Math.Clamp(to, 50, 10000), Math.Clamp(th, 1, 500), _scanCts.Token))
                {
                    Dispatcher.UIThread.Post(() =>
                    {
                        results.Add(r);
                        cardOpen.Text = results.Count.ToString();
                        cardDur.Text = $"{sw.Elapsed.TotalSeconds:F1}s";
                    });
                }
                sw.Stop();
                Dispatcher.UIThread.Post(() =>
                {
                    cardDur.Text = $"{sw.Elapsed.TotalSeconds:F1}s";
                    statusLine.Text = $"Done — {results.Count} open port(s).";
                });
            }
            catch (OperationCanceledException)
            {
                Dispatcher.UIThread.Post(() => statusLine.Text = "Stopped.");
            }
        };
        stopBtn.Click += (_, _) => _scanCts?.Cancel();

        var grid = new DataGrid { AutoGenerateColumns = false, IsReadOnly = true, ItemsSource = results, BorderThickness = new Thickness(1), BorderBrush = UiFactory.Res("CardBorder", "#2A2A35") };
        grid.Columns.Add(new DataGridTextColumn { Header = "PORT", Binding = new global::Avalonia.Data.Binding("Port"), Width = new DataGridLength(90) });
        grid.Columns.Add(new DataGridTextColumn { Header = "SERVICE", Binding = new global::Avalonia.Data.Binding("Service"), Width = new DataGridLength(160) });
        grid.Columns.Add(new DataGridTextColumn { Header = "PROTOCOL", Binding = new global::Avalonia.Data.Binding("Proto"), Width = new DataGridLength(90) });
        grid.Columns.Add(new DataGridTextColumn { Header = "STATE", Binding = new global::Avalonia.Data.Binding("State"), Width = new DataGridLength(90) });
        grid.Columns.Add(new DataGridTextColumn { Header = "RTT", Binding = new global::Avalonia.Data.Binding("ElapsedText"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });

        root.Children.Add(cfg);
        Grid.SetRow(actions, 1);
        root.Children.Add(actions);
        Grid.SetRow(statsRow, 2);
        root.Children.Add(statsRow);
        Grid.SetRow(grid, 3);
        root.Children.Add(grid);
        return root;
    }

    private static Control Stepper(TextBox box, int dec, int inc, int min, int max)
    {
        var dBtn = new Button { Content = "−", Padding = new Thickness(7, 3), MinWidth = 26 };
        dBtn.Classes.Add("ghost");
        var iBtn = new Button { Content = "+", Padding = new Thickness(7, 3), MinWidth = 26 };
        iBtn.Classes.Add("ghost");
        dBtn.Click += (_, _) => { int.TryParse(box.Text, out var v); box.Text = Math.Clamp(v + dec, min, max).ToString(); };
        iBtn.Click += (_, _) => { int.TryParse(box.Text, out var v); box.Text = Math.Clamp(v + inc, min, max).ToString(); };
        return new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4, Children = { dBtn, box, iBtn } };
    }

    private Control BuildTraceTab()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,*"), MaxWidth = 820, HorizontalAlignment = HorizontalAlignment.Left };
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 0, 0, 10) };
        var target = new TextBox { Watermark = "Host or IP (e.g. 1.1.1.1)", Width = 280, Text = _prefill };
        var hops = new TextBox { Watermark = "Hops", Text = "30", Width = 68 };
        var start = new Button { Content = "Trace" };
        start.Classes.Add("rs-primary");
        var stop = new Button { Content = "Stop" };
        stop.Classes.Add("ghost");
        var clear = new Button { Content = "Clear" };
        clear.Classes.Add("ghost");
        var log = new TextBox { IsReadOnly = true, AcceptsReturn = true, FontFamily = new FontFamily("monospace"), FontSize = 11.5, MinHeight = 280 };

        start.Click += async (_, _) =>
        {
            _traceCts?.Cancel();
            _traceCts = new CancellationTokenSource();
            int.TryParse(hops.Text, out var h);
            log.Text = "";
            try
            {
                await foreach (var line in _tools.TracerouteAsync(target.Text ?? "", h > 0 ? h : 30, _traceCts.Token))
                    Dispatcher.UIThread.Post(() => log.Text += line + "\n");
            }
            catch (OperationCanceledException) { }
        };
        stop.Click += (_, _) => _traceCts?.Cancel();
        clear.Click += (_, _) => log.Text = "";

        row.Children.Add(target);
        row.Children.Add(hops);
        row.Children.Add(start);
        row.Children.Add(stop);
        row.Children.Add(clear);
        root.Children.Add(row);
        Grid.SetRow(log, 1);
        root.Children.Add(log);
        return root;
    }

    private Control BuildPacketTesterTab()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,*"), MaxWidth = 820, HorizontalAlignment = HorizontalAlignment.Left };
        var form = new StackPanel { Spacing = 8, Margin = new Thickness(0, 0, 0, 10) };

        var r1 = new WrapPanel { Orientation = Orientation.Horizontal };
        var target = new TextBox { Watermark = "Target IPv4 (e.g. 192.168.1.50)", Text = _prefill, Width = 220 };
        var port = new TextBox { Text = _prefillPort > 0 ? _prefillPort.ToString() : "3074", Width = 80 };
        var proto = new ComboBox { ItemsSource = new[] { "UDP", "TCP" }, SelectedIndex = 0, Width = 84 };
        var payloadType = new ComboBox { ItemsSource = new[] { "ASCII", "HEX" }, SelectedIndex = 0, Width = 84 };
        var count = new TextBox { Text = "1", Width = 70 };
        var interval = new TextBox { Text = "50", Width = 78 };
        var loopChk = new CheckBox { Content = "Loop", VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(4, 16, 8, 0) };

        r1.Children.Add(WrapLabeled("TARGET IPv4", target));
        r1.Children.Add(WrapLabeled("PORT", port));
        r1.Children.Add(WrapLabeled("PROTOCOL", proto));
        r1.Children.Add(WrapLabeled("PAYLOAD TYPE", payloadType));
        r1.Children.Add(WrapLabeled("COUNT", count));
        r1.Children.Add(WrapLabeled("INTERVAL (ms)", interval));
        r1.Children.Add(loopChk);

        var payload = new TextBox { Watermark = "ASCII text or hex bytes (e.g. FF 00 A1 or 0xFF,0x00,0xA1)", Text = "rhinosniff-test" };

        var btns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var sendBtn = new Button { Content = "Send" };
        sendBtn.Classes.Add("rs-primary");
        var stopBtn = new Button { Content = "Stop" };
        stopBtn.Classes.Add("ghost");
        var clearBtn = new Button { Content = "Clear Log" };
        clearBtn.Classes.Add("ghost");
        var statusLine = new TextBlock { VerticalAlignment = VerticalAlignment.Center, FontSize = 11.5, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") };
        btns.Children.Add(sendBtn);
        btns.Children.Add(stopBtn);
        btns.Children.Add(clearBtn);
        btns.Children.Add(statusLine);

        var log = new TextBox { IsReadOnly = true, AcceptsReturn = true, FontFamily = new FontFamily("monospace"), FontSize = 11.5, MinHeight = 220 };

        sendBtn.Click += async (_, _) =>
        {
            _pktCts?.Cancel();
            _pktCts = new CancellationTokenSource();
            var ct = _pktCts.Token;
            int.TryParse(port.Text, out var p);
            int.TryParse(count.Text, out var c);
            int.TryParse(interval.Text, out var iv);
            var isUdp = proto.SelectedIndex == 0;
            var isHex = payloadType.SelectedIndex == 1;
            var bytes = isHex ? ParseHex(payload.Text ?? "") : Encoding.UTF8.GetBytes(payload.Text ?? "");
            statusLine.Text = "Sending...";
            try
            {
                do
                {
                    var res = await _tools.SendPacketTestAsync(target.Text ?? "", p > 0 ? p : 3074, isUdp, bytes, Math.Clamp(c, 1, 50), ct);
                    Dispatcher.UIThread.Post(() => log.Text += $"[{DateTime.Now:HH:mm:ss}] {res}\n");
                    if (loopChk.IsChecked == true && !ct.IsCancellationRequested)
                        await Task.Delay(Math.Clamp(iv, 10, 60000), ct);
                } while (loopChk.IsChecked == true && !ct.IsCancellationRequested);
                Dispatcher.UIThread.Post(() => statusLine.Text = "Done.");
            }
            catch (OperationCanceledException)
            {
                Dispatcher.UIThread.Post(() => statusLine.Text = "Stopped.");
            }
        };
        stopBtn.Click += (_, _) => _pktCts?.Cancel();
        clearBtn.Click += (_, _) => log.Text = "";

        form.Children.Add(r1);
        form.Children.Add(UiFactory.FieldLabel("Payload"));
        form.Children.Add(payload);
        form.Children.Add(btns);
        root.Children.Add(UiFactory.Card(form, new Thickness(14)));
        Grid.SetRow(log, 1);
        root.Children.Add(log);
        return root;
    }

    private Control BuildAdaptersTab()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*") };
        var top = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 0, 0, 10) };
        var refreshBtn = new Button { Content = "Refresh Adapters" };
        refreshBtn.Classes.Add("ghost");
        top.Children.Add(refreshBtn);

        var detailText = new TextBlock { FontFamily = new FontFamily("monospace"), FontSize = 11.5, TextWrapping = TextWrapping.Wrap, Foreground = UiFactory.Res("TextSecondary", "#D1D5DB"), Text = "Select an adapter row to view details." };
        var detailCard = UiFactory.Card(detailText, new Thickness(14, 10));
        detailCard.Margin = new Thickness(0, 0, 0, 10);

        var items = new ObservableCollection<AdapterInfo>();
        var grid = new DataGrid { AutoGenerateColumns = false, IsReadOnly = true, ItemsSource = items, BorderThickness = new Thickness(1), BorderBrush = UiFactory.Res("CardBorder", "#2A2A35") };
        grid.Columns.Add(new DataGridTextColumn { Header = "Name", Binding = new global::Avalonia.Data.Binding("Name"), Width = new DataGridLength(110) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Description", Binding = new global::Avalonia.Data.Binding("Description"), Width = new DataGridLength(160) });
        grid.Columns.Add(new DataGridTextColumn { Header = "IPv4", Binding = new global::Avalonia.Data.Binding("IpAddress"), Width = new DataGridLength(130) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Mask", Binding = new global::Avalonia.Data.Binding("Netmask"), Width = new DataGridLength(115) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Gateway", Binding = new global::Avalonia.Data.Binding("Gateway"), Width = new DataGridLength(120) });
        grid.Columns.Add(new DataGridTextColumn { Header = "MAC", Binding = new global::Avalonia.Data.Binding("MacAddress"), Width = new DataGridLength(145) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Type", Binding = new global::Avalonia.Data.Binding("Type"), Width = new DataGridLength(100) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Speed", Binding = new global::Avalonia.Data.Binding("Speed"), Width = new DataGridLength(85) });
        grid.Columns.Add(new DataGridCheckBoxColumn { Header = "Up", Binding = new global::Avalonia.Data.Binding("IsUp"), Width = new DataGridLength(48) });
        grid.SelectionChanged += (_, _) =>
        {
            if (grid.SelectedItem is AdapterInfo a)
            {
                detailText.Text = $"Name: {a.Name} ({a.Description})   MAC: {a.MacAddress}   Type: {a.Type}   Speed: {a.Speed}\nIPv4: {a.IpAddress} / {a.Netmask}   IPv6: {a.Ipv6Address}   Gateway: {a.Gateway}   Loopback: {a.IsLoopback}   Up: {a.IsUp}";
            }
        };

        async Task Load()
        {
            var list = await _tools.GetAdapterDetailsAsync();
            Dispatcher.UIThread.Post(() =>
            {
                items.Clear();
                foreach (var a in list) items.Add(a);
            });
        }
        refreshBtn.Click += async (_, _) => await Load();
        _ = Load();

        root.Children.Add(top);
        Grid.SetRow(detailCard, 1);
        root.Children.Add(detailCard);
        Grid.SetRow(grid, 2);
        root.Children.Add(grid);
        return root;
    }

    private static byte[] ParseHex(string input)
    {
        var clean = input.Replace("0x", "", StringComparison.OrdinalIgnoreCase).Replace(" ", "").Replace(",", "").Replace("-", "");
        if (clean.Length % 2 != 0) clean = "0" + clean;
        var list = new List<byte>();
        for (int i = 0; i + 1 < clean.Length; i += 2)
            if (byte.TryParse(clean.AsSpan(i, 2), NumberStyles.HexNumber, null, out var b))
                list.Add(b);
        return list.ToArray();
    }

    private static List<int> ParsePorts(string text)
    {
        var set = new SortedSet<int>();
        foreach (var part in text.Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var dash = part.IndexOf('-');
            if (dash > 0 && int.TryParse(part[..dash], out var lo) && int.TryParse(part[(dash + 1)..], out var hi))
            {
                for (int p = Math.Max(1, lo); p <= Math.Min(65535, hi); p++) set.Add(p);
            }
            else if (int.TryParse(part, out var single) && single is >= 1 and <= 65535)
            {
                set.Add(single);
            }
        }
        return set.ToList();
    }
}
