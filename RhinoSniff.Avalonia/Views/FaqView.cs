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
        var panel = new StackPanel { Spacing = 10, MaxWidth = 760, HorizontalAlignment = HorizontalAlignment.Left };
        panel.Children.Add(UiFactory.PageHeader("FAQ", $"RhinoSniff v3.0.3.0 — running on {platformName} (.NET 8 + Avalonia)."));

        (string q, string a)[] items =
        {
            ("How does packet capture work without root on Linux?", "RhinoSniff streams live pcap frames from /usr/bin/dumpcap using the wireshark group permissions, parsed directly in C# inside RhinoSniff.Core."),
            ("How does Windows capture work?", "Windows uses Npcap via SharpPcap and PacketDotNet behind the same IPacketCaptureProvider interface."),
            ("How do game filters work?", "Enable any preset under Filters -> Packet Filters. Choose Highlight to show matches in Filtered Traffic, or Discard to suppress them."),
            ("Where are settings and IP Storage saved?", "All configuration, GeoIP cache, and saved IPs live under ~/.config/RhinoSniff on Linux and %APPDATA%\\RhinoSniff on Windows."),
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
