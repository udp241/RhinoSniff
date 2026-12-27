using System.Globalization;
using Avalonia;
using Avalonia.Data.Converters;
using Avalonia.Media;
using RhinoSniff.Avalonia.Services;

namespace RhinoSniff.Avalonia.Converters;

public sealed class FlagBitmapConverter : IValueConverter
{
    public static readonly FlagBitmapConverter Instance = new();
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => FlagLoader.Load(value as string);
    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => null;
}

public sealed class ProtocolBrushConverter : IValueConverter
{
    public static readonly ProtocolBrushConverter Background = new(true);
    public static readonly ProtocolBrushConverter Foreground = new(false);

    private readonly bool _bg;
    private ProtocolBrushConverter(bool bg) => _bg = bg;

    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var proto = (value as string ?? "").ToUpperInvariant();
        var key = proto switch
        {
            "TCP" => _bg ? "ProtoTcpBg" : "ProtoTcpText",
            "UDP" => _bg ? "ProtoUdpBg" : "ProtoUdpText",
            _ => _bg ? "ProtoBothBg" : "ProtoBothText"
        };
        if (Application.Current?.TryGetResource(key, Application.Current.ActualThemeVariant, out var res) == true && res is IBrush b)
            return b;
        return _bg ? Brushes.Transparent : Brushes.White;
    }

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => null;
}
