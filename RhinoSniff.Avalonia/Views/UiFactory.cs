using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;

namespace RhinoSniff.Avalonia.Views;

internal static class UiFactory
{
    public static IBrush Res(string key, string fallbackHex = "#FFFFFF")
    {
        if (Application.Current?.TryGetResource(key, Application.Current.ActualThemeVariant, out var val) == true && val is IBrush b)
            return b;
        return new SolidColorBrush(Color.Parse(fallbackHex));
    }

    public static Border Card(Control child, Thickness? padding = null) => new()
    {
        CornerRadius = new CornerRadius(7),
        Padding = padding ?? new Thickness(14),
        BorderThickness = new Thickness(1),
        Background = Res("CardBg", "#151520"),
        BorderBrush = Res("CardBorder", "#2A2A35"),
        Child = child
    };

    public static StackPanel PageHeader(string title, string subtitle) => new()
    {
        Spacing = 3,
        Margin = new Thickness(0, 0, 0, 14),
        Children =
        {
            new TextBlock { Text = title, FontSize = 18, FontWeight = FontWeight.SemiBold, Foreground = Res("TextPrimary", "#FFFFFF") },
            new TextBlock { Text = subtitle, FontSize = 11.5, Foreground = Res("TextMuted", "#9CA3AF") }
        }
    };

    public static TextBlock FieldLabel(string text) => new()
    {
        Text = text.ToUpperInvariant(),
        FontSize = 10,
        FontWeight = FontWeight.SemiBold,
        Foreground = Res("TextMuted", "#9CA3AF"),
        Margin = new Thickness(0, 0, 0, 4)
    };

    public static Button PillButton(string text, bool active, Action onClick)
    {
        var btn = new Button
        {
            Content = text,
            CornerRadius = new CornerRadius(5),
            Padding = new Thickness(12, 6),
            FontSize = 11.5,
            FontWeight = active ? FontWeight.SemiBold : FontWeight.Normal,
            Cursor = new global::Avalonia.Input.Cursor(global::Avalonia.Input.StandardCursorType.Hand),
            BorderThickness = new Thickness(1),
            Background = active ? Res("AccentSoftBrush", "#1A00BFA5") : Res("CardBg", "#151520"),
            Foreground = active ? Res("AccentBrush", "#00BFA5") : Res("TextSecondary", "#D1D5DB"),
            BorderBrush = active ? Res("AccentBrush", "#00BFA5") : Res("CardBorder", "#2A2A35")
        };
        btn.Click += (_, _) => onClick();
        return btn;
    }
}
