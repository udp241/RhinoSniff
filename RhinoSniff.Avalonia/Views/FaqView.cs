using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;

namespace RhinoSniff.Avalonia.Views;

public sealed class FaqView : UserControl
{
    public FaqView(string platformName)
    {
        Margin = new Thickness(18, 16);
        var panel = new StackPanel { Spacing = 10, MaxWidth = 780, HorizontalAlignment = HorizontalAlignment.Left };
        panel.Children.Add(UiFactory.PageHeader("FAQ", $"RhinoSniff v3.0.3.0 — running on {platformName} (.NET 8 + Avalonia)."));

        (string q, string a)[] items =
        {
            ("How does packet capture work without root on Linux?", "RhinoSniff streams live pcap frames from /usr/bin/dumpcap using the wireshark group permissions, parsed directly in C# inside RhinoSniff.Core."),
            ("How does Windows capture work?", "Windows uses Npcap via SharpPcap and PacketDotNet behind the same IPacketCaptureProvider interface."),
            ("How do game filters, custom ranges, and user rules work?", "Open Filters -> Packet Filters to enable 30+ presets (Highlight or Discard), add Port Blacklist / Whitelist rules, define custom port ranges, or create advanced rules matching CIDR, hex payloads, and packet length."),
            ("What do the PlayStation / XBOX source pills do?", "On the Filtered Traffic tab, use Source pills (Packet Filters, PlayStation, XBOX) to narrow matched rows by platform."),
            ("How do I see console traffic through Hotspot or ICS?", "Open Hotspot to either host a Wi-Fi AP (nmcli on Linux, Mobile Hotspot on Windows) or bridge an Ethernet interface using Internet Sharing (ICS), then capture on your internet-facing adapter."),
            ("Can I export captures to Wireshark or inspect flows?", "Right-click any row in Network Monitor for Inspect Flow (payload hex/ASCII preview), Locate (advanced), Packet Test, Port Scan, TCP Probe, Export PCAP, and WHOIS All."),
            ("Where are settings, GeoIP cache, and IP Storage saved?", "All configuration files live under ~/.config/RhinoSniff on Linux and %APPDATA%\\RhinoSniff on Windows."),
            ("Keyboard shortcuts?", "Default shortcuts: Ctrl+F (Move to Filtered), Ctrl+D (Clear Row), Ctrl+Shift+D (Clear All), Ctrl+Shift+C (Copy IP). Additional global bindings can be customized under Settings -> Hotkeys."),
            ("Need help or updates?", "Community links: discord.gg/icmp  •  t.me/ncahq")
        };

        foreach (var (q, a) in items)
        {
            panel.Children.Add(UiFactory.Card(new StackPanel
            {
                Spacing = 4,
                Children =
                {
                    new TextBlock { Text = q, FontWeight = FontWeight.SemiBold, FontSize = 13, Foreground = UiFactory.Res("TextPrimary", "#FFFFFF") },
                    new TextBlock { Text = a, FontSize = 11.5, TextWrapping = TextWrapping.Wrap, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") }
                }
            }, new Thickness(14, 12)));
        }

        var links = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 6, 0, 0) };
        links.Children.Add(LinkBtn("Discord — discord.gg/icmp", "https://discord.gg/icmp"));
        links.Children.Add(LinkBtn("Telegram — t.me/ncahq", "https://t.me/ncahq"));
        panel.Children.Add(links);

        Content = new ScrollViewer { Content = panel };
    }

    private static Button LinkBtn(string text, string url)
    {
        var b = new Button { Content = text };
        b.Classes.Add("ghost");
        b.Click += (_, _) =>
        {
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
        };
        return b;
    }
}
