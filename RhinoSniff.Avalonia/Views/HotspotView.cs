using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Threading;
using RhinoSniff.Core.Interfaces;

namespace RhinoSniff.Avalonia.Views;

public sealed class HotspotView : UserControl
{
    private readonly IHotspotProvider _hotspot;
    private readonly TextBox _ssid = new() { Text = "RhinoSniff-AP", Width = 280 };
    private readonly TextBox _pass = new() { Text = "rhinosniff123", Width = 280, PasswordChar = '•' };
    private readonly TextBox _iface = new() { Watermark = "Optional Wi-Fi interface (e.g. wlan0)", Width = 280 };
    private readonly TextBlock _status = new() { Text = "Checking...", FontSize = 12 };

    public HotspotView(IHotspotProvider hotspot)
    {
        _hotspot = hotspot;
        Margin = new Thickness(18, 16);
        Build();
        _ = RefreshAsync();
    }

    private void Build()
    {
        var panel = new StackPanel { Spacing = 14, MaxWidth = 560, HorizontalAlignment = HorizontalAlignment.Left };
        panel.Children.Add(UiFactory.PageHeader("Hotspot", "Host a local Wi-Fi access point to capture traffic from consoles or mobile devices."));

        var form = new StackPanel { Spacing = 10 };
        form.Children.Add(UiFactory.FieldLabel("SSID"));
        form.Children.Add(_ssid);
        form.Children.Add(UiFactory.FieldLabel("Password (8+ characters)"));
        form.Children.Add(_pass);
        form.Children.Add(UiFactory.FieldLabel("Interface"));
        form.Children.Add(_iface);

        var btns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 6, 0, 0) };
        var startBtn = new Button { Content = "Start Hotspot" };
        startBtn.Classes.Add("rs-primary");
        startBtn.Click += async (_, _) =>
        {
            var res = await _hotspot.StartAsync(_ssid.Text ?? "RhinoSniff-AP", _pass.Text ?? "", _iface.Text);
            _status.Text = res.Message;
        };
        var stopBtn = new Button { Content = "Stop Hotspot" };
        stopBtn.Classes.Add("ghost");
        stopBtn.Click += async (_, _) =>
        {
            var res = await _hotspot.StopAsync();
            _status.Text = res.Message;
        };
        var refreshBtn = new Button { Content = "Refresh" };
        refreshBtn.Classes.Add("ghost");
        refreshBtn.Click += async (_, _) => await RefreshAsync();
        btns.Children.Add(startBtn);
        btns.Children.Add(stopBtn);
        btns.Children.Add(refreshBtn);
        form.Children.Add(btns);

        panel.Children.Add(UiFactory.Card(form, new Thickness(16)));
        _status.Foreground = UiFactory.Res("TextSecondary", "#D1D5DB");
        panel.Children.Add(UiFactory.Card(new StackPanel { Spacing = 4, Children = { UiFactory.FieldLabel("Status"), _status } }, new Thickness(14)));
        Content = panel;
    }

    private async Task RefreshAsync()
    {
        var st = await _hotspot.GetStatusAsync();
        Dispatcher.UIThread.Post(() =>
        {
            _status.Text = st.Message + (string.IsNullOrEmpty(st.InterfaceName) ? "" : $" ({st.InterfaceName})");
            if (!string.IsNullOrEmpty(st.InterfaceName) && string.IsNullOrWhiteSpace(_iface.Text))
                _iface.Text = st.InterfaceName;
        });
    }
}
