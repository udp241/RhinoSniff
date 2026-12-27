using System.Collections.ObjectModel;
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
    private readonly ContentControl _body = new();
    private string _tab = "geo";
    private string _prefill = "";
    private CancellationTokenSource? _pingCts;
    private CancellationTokenSource? _scanCts;
    private CancellationTokenSource? _traceCts;

    public ToolsView(IPlatformToolsProvider tools, GeoIpService geo)
    {
        _tools = tools;
        _geo = geo;
        Margin = new Thickness(18, 16);
        Rebuild();
    }

    public void OpenTool(string tab, string? target = null)
    {
        _pingCts?.Cancel();
        _scanCts?.Cancel();
        _traceCts?.Cancel();
        _tab = tab;
        if (!string.IsNullOrWhiteSpace(target)) _prefill = target;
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

        _body.Content = _tab switch
        {
            "ping" => BuildPingTab(),
            "scan" => BuildScanTab(),
            "trace" => BuildTraceTab(),
            "pkt" => BuildPacketTesterTab(),
            "adapters" => BuildAdaptersTab(),
            _ => BuildGeoTab()
        };
        Grid.SetRow(_body, 2);
        root.Children.Add(_body);
        Content = root;
    }

    private Control BuildGeoTab()
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left };
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var box = new TextBox { Watermark = "IP address, hostname, or URL (e.g. 1.1.1.1)", Width = 340, Text = _prefill };
        var go = new Button { Content = "Lookup" };
        go.Classes.Add("rs-primary");
        var output = new TextBlock { FontFamily = new FontFamily("monospace"), FontSize = 12, TextWrapping = TextWrapping.Wrap, Foreground = UiFactory.Res("TextSecondary", "#D1D5DB") };
        var dnsBtn = new Button { Content = "DNS" };
        dnsBtn.Classes.Add("ghost");

        async Task RunGeo()
        {
            output.Text = "Looking up...";
            var res = await _geo.LookupDirectAsync(box.Text ?? "");
            output.Text = res == null
                ? "Lookup failed or returned no data."
                : string.Join('\n', new[]
                {
                    $"IP:       {res.Query}",
                    $"Country:  {res.Country} ({res.CountryCode})",
                    $"Region:   {res.Region}",
                    $"City:     {res.City} {res.Zip}".TrimEnd(),
                    $"ISP:      {res.Isp}",
                    $"Org:      {res.Organization}",
                    $"ASN:      {res.Asn}",
                    $"Reverse:  {res.Hostname}",
                    $"Coords:   {res.Latitude}, {res.Longitude}",
                    $"Timezone: {res.Timezone}",
                    $"Flags:    {(res.IsProxy ? "Proxy " : "")}{(res.IsHosting ? "Hosting " : "")}{(res.IsHotspot ? "Mobile" : "")}".Trim()
                });
        }

        go.Click += async (_, _) => await RunGeo();
        box.KeyDown += async (_, e) => { if (e.Key == global::Avalonia.Input.Key.Enter) await RunGeo(); };
        dnsBtn.Click += async (_, _) => { output.Text = await _tools.DnsLookupAsync(box.Text ?? ""); };
        row.Children.Add(box);
        row.Children.Add(go);
        row.Children.Add(dnsBtn);
        panel.Children.Add(row);
        panel.Children.Add(UiFactory.Card(output, new Thickness(14)));
        if (!string.IsNullOrWhiteSpace(_prefill)) _ = RunGeo();
        return new ScrollViewer { Content = panel };
    }

    private Control BuildPingTab()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,*"), MaxWidth = 780, HorizontalAlignment = HorizontalAlignment.Left };
        var row = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 10) };
        var target = new TextBox { Watermark = "Host or IP", Width = 220, Text = _prefill, Margin = new Thickness(0, 0, 8, 6) };
        var mode = new ComboBox { ItemsSource = Enum.GetValues<PingMode>(), SelectedIndex = 0, Width = 92, Margin = new Thickness(0, 0, 8, 6) };
        var port = new TextBox { Watermark = "Port", Text = "80", Width = 68, Margin = new Thickness(0, 0, 8, 6) };
        var count = new TextBox { Watermark = "Count", Text = "6", Width = 68, Margin = new Thickness(0, 0, 8, 6) };
        var start = new Button { Content = "Start", Margin = new Thickness(0, 0, 8, 6) };
        start.Classes.Add("rs-primary");
        var stop = new Button { Content = "Stop", Margin = new Thickness(0, 0, 8, 6) };
        stop.Classes.Add("ghost");
        var log = new TextBox { IsReadOnly = true, AcceptsReturn = true, FontFamily = new FontFamily("monospace"), FontSize = 11.5, MinHeight = 280 };

        start.Click += async (_, _) =>
        {
            _pingCts?.Cancel();
            _pingCts = new CancellationTokenSource();
            int.TryParse(port.Text, out var p);
            int.TryParse(count.Text, out var c);
            var m = (PingMode)(mode.SelectedItem ?? PingMode.Icmp);
            log.Text = $"Pinging {target.Text} ({m})...\n";
            try
            {
                await foreach (var r in _tools.PingAsync(target.Text ?? "", m, p > 0 ? p : 80, c > 0 ? c : 6, 1500, 32, _pingCts.Token))
                {
                    var line = r.Success
                        ? $"[{r.Sequence}] Reply from {r.Address}: time={r.ElapsedMs}ms{(r.Ttl > 0 ? $" TTL={r.Ttl}" : "")} ({r.Status})"
                        : $"[{r.Sequence}] {r.Address}: {r.Status}";
                    Dispatcher.UIThread.Post(() => log.Text += line + "\n");
                }
            }
            catch (OperationCanceledException) { }
        };
        stop.Click += (_, _) => _pingCts?.Cancel();

        foreach (var c in new Control[] { target, mode, port, count, start, stop }) row.Children.Add(c);
        root.Children.Add(row);
        Grid.SetRow(log, 1);
        root.Children.Add(log);
        return root;
    }

    private Control BuildScanTab()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,*") };
        var row = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 10) };
        var target = new TextBox { Watermark = "Target IP / host", Width = 220, Text = _prefill, Margin = new Thickness(0, 0, 8, 6) };
        var portsBox = new TextBox { Watermark = "Ports (e.g. 22,80,443 or 1-1024)", Text = "21,22,23,53,80,443,445,3074,3306,3389,3478,5000,8080,8443", Width = 280, Margin = new Thickness(0, 0, 8, 6) };
        var proto = new ComboBox { ItemsSource = Enum.GetValues<ScanProtocol>(), SelectedIndex = 0, Width = 80, Margin = new Thickness(0, 0, 8, 6) };
        var start = new Button { Content = "Scan", Margin = new Thickness(0, 0, 8, 6) };
        start.Classes.Add("rs-primary");
        var stop = new Button { Content = "Stop", Margin = new Thickness(0, 0, 8, 6) };
        stop.Classes.Add("ghost");
        var results = new ObservableCollection<PortScanResult>();

        start.Click += async (_, _) =>
        {
            _scanCts?.Cancel();
            _scanCts = new CancellationTokenSource();
            results.Clear();
            var list = ParsePorts(portsBox.Text ?? "");
            var sp = (ScanProtocol)(proto.SelectedItem ?? ScanProtocol.Tcp);
            try
            {
                await foreach (var r in _tools.PortScanAsync(target.Text ?? "", sp, list, 600, 64, _scanCts.Token))
                    Dispatcher.UIThread.Post(() => results.Add(r));
            }
            catch (OperationCanceledException) { }
        };
        stop.Click += (_, _) => _scanCts?.Cancel();

        foreach (var c in new Control[] { target, portsBox, proto, start, stop }) row.Children.Add(c);
        root.Children.Add(row);

        var grid = new DataGrid { AutoGenerateColumns = false, IsReadOnly = true, ItemsSource = results, BorderThickness = new Thickness(1), BorderBrush = UiFactory.Res("CardBorder", "#2A2A35") };
        grid.Columns.Add(new DataGridTextColumn { Header = "Port", Binding = new global::Avalonia.Data.Binding("Port"), Width = new DataGridLength(90) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Proto", Binding = new global::Avalonia.Data.Binding("Proto"), Width = new DataGridLength(80) });
        grid.Columns.Add(new DataGridTextColumn { Header = "State", Binding = new global::Avalonia.Data.Binding("State"), Width = new DataGridLength(90) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Service", Binding = new global::Avalonia.Data.Binding("Service"), Width = new DataGridLength(160) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Time", Binding = new global::Avalonia.Data.Binding("ElapsedText"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        Grid.SetRow(grid, 1);
        root.Children.Add(grid);
        return root;
    }

    private Control BuildTraceTab()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,*"), MaxWidth = 780, HorizontalAlignment = HorizontalAlignment.Left };
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 0, 0, 10) };
        var target = new TextBox { Watermark = "Host or IP (e.g. 1.1.1.1)", Width = 280, Text = _prefill };
        var start = new Button { Content = "Trace" };
        start.Classes.Add("rs-primary");
        var stop = new Button { Content = "Stop" };
        stop.Classes.Add("ghost");
        var log = new TextBox { IsReadOnly = true, AcceptsReturn = true, FontFamily = new FontFamily("monospace"), FontSize = 11.5, MinHeight = 280 };

        start.Click += async (_, _) =>
        {
            _traceCts?.Cancel();
            _traceCts = new CancellationTokenSource();
            log.Text = "";
            try
            {
                await foreach (var line in _tools.TracerouteAsync(target.Text ?? "", 30, _traceCts.Token))
                    Dispatcher.UIThread.Post(() => log.Text += line + "\n");
            }
            catch (OperationCanceledException) { }
        };
        stop.Click += (_, _) => _traceCts?.Cancel();

        row.Children.Add(target);
        row.Children.Add(start);
        row.Children.Add(stop);
        root.Children.Add(row);
        Grid.SetRow(log, 1);
        root.Children.Add(log);
        return root;
    }

    private Control BuildPacketTesterTab()
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 600, HorizontalAlignment = HorizontalAlignment.Left };
        var target = new TextBox { Watermark = "Target IP / host", Text = _prefill };
        var port = new TextBox { Watermark = "Port", Text = "9000", Width = 100 };
        var count = new TextBox { Watermark = "Count", Text = "1", Width = 100 };
        var proto = new ComboBox { ItemsSource = new[] { "UDP", "TCP" }, SelectedIndex = 0, Width = 90 };
        var payload = new TextBox { Watermark = "Payload text", Text = "rhinosniff-test" };
        var result = new TextBlock { Foreground = UiFactory.Res("TextSecondary", "#D1D5DB"), FontSize = 12 };
        var send = new Button { Content = "Send Test Packet(s)" };
        send.Classes.Add("rs-primary");
        send.Click += async (_, _) =>
        {
            int.TryParse(port.Text, out var p);
            int.TryParse(count.Text, out var c);
            var bytes = Encoding.UTF8.GetBytes(payload.Text ?? "");
            result.Text = await _tools.SendPacketTestAsync(target.Text ?? "", p > 0 ? p : 9000, proto.SelectedIndex == 0, bytes, Math.Clamp(c, 1, 50));
        };

        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        row.Children.Add(proto);
        row.Children.Add(port);
        row.Children.Add(count);

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 8,
            Children = { UiFactory.FieldLabel("Target"), target, UiFactory.FieldLabel("Protocol / Port / Count"), row, UiFactory.FieldLabel("Payload"), payload, send, result }
        }, new Thickness(16)));
        return panel;
    }

    private Control BuildAdaptersTab()
    {
        var items = new ObservableCollection<AdapterInfo>();
        var grid = new DataGrid { AutoGenerateColumns = false, IsReadOnly = true, ItemsSource = items, BorderThickness = new Thickness(1), BorderBrush = UiFactory.Res("CardBorder", "#2A2A35") };
        grid.Columns.Add(new DataGridTextColumn { Header = "Name", Binding = new global::Avalonia.Data.Binding("Name"), Width = new DataGridLength(120) });
        grid.Columns.Add(new DataGridTextColumn { Header = "IPv4", Binding = new global::Avalonia.Data.Binding("IpAddress"), Width = new DataGridLength(130) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Mask", Binding = new global::Avalonia.Data.Binding("Netmask"), Width = new DataGridLength(120) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Gateway", Binding = new global::Avalonia.Data.Binding("Gateway"), Width = new DataGridLength(125) });
        grid.Columns.Add(new DataGridTextColumn { Header = "MAC", Binding = new global::Avalonia.Data.Binding("MacAddress"), Width = new DataGridLength(150) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Type", Binding = new global::Avalonia.Data.Binding("Type"), Width = new DataGridLength(110) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Speed", Binding = new global::Avalonia.Data.Binding("Speed"), Width = new DataGridLength(90) });
        grid.Columns.Add(new DataGridCheckBoxColumn { Header = "Up", Binding = new global::Avalonia.Data.Binding("IsUp"), Width = new DataGridLength(50) });

        _ = Task.Run(async () =>
        {
            var list = await _tools.GetAdapterDetailsAsync();
            Dispatcher.UIThread.Post(() => { foreach (var a in list) items.Add(a); });
        });
        return grid;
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
