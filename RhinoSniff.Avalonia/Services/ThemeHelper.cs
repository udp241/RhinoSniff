using Avalonia;
using Avalonia.Media;
using Avalonia.Styling;

namespace RhinoSniff.Avalonia.Services;

public static class ThemeHelper
{
    public static void Apply(Application app, bool darkMode, string accentHex)
    {
        app.RequestedThemeVariant = darkMode ? ThemeVariant.Dark : ThemeVariant.Light;
        var res = app.Resources;

        Color Parse(string hex, string fallback)
        {
            try { return Color.Parse(hex); }
            catch { return Color.Parse(fallback); }
        }

        void Set(string key, Color color) => res[key] = new SolidColorBrush(color);

        var accent = Parse(accentHex, "#00BFA5");
        var accentDark = Color.FromArgb(255, (byte)Math.Max(0, accent.R - 30), (byte)Math.Max(0, accent.G - 30), (byte)Math.Max(0, accent.B - 30));
        var accentLight = Color.FromArgb(255, (byte)Math.Min(255, accent.R + 28), (byte)Math.Min(255, accent.G + 28), (byte)Math.Min(255, accent.B + 28));
        var accentSoft = Color.FromArgb(34, accent.R, accent.G, accent.B);

        res["SystemAccentColor"] = accent;
        res["SystemAccentColorDark1"] = accentDark;
        res["SystemAccentColorDark2"] = accentDark;
        res["SystemAccentColorDark3"] = accentDark;
        res["SystemAccentColorLight1"] = accentLight;
        res["SystemAccentColorLight2"] = accentLight;
        res["SystemAccentColorLight3"] = accentLight;

        Set("CheckBoxCheckBackgroundFillChecked", accent);
        Set("CheckBoxCheckBackgroundFillCheckedPointerOver", accentLight);
        Set("CheckBoxCheckBackgroundFillCheckedPressed", accentDark);
        Set("CheckBoxCheckBackgroundStrokeChecked", accent);
        Set("CheckBoxCheckBackgroundStrokeCheckedPointerOver", accentLight);
        Set("CheckBoxCheckBackgroundStrokeCheckedPressed", accentDark);
        Set("CheckBoxCheckGlyphForegroundChecked", Color.Parse("#081014"));
        Set("CheckBoxCheckGlyphForegroundCheckedPointerOver", Color.Parse("#081014"));
        Set("CheckBoxCheckGlyphForegroundCheckedPressed", Color.Parse("#081014"));
        Set("ToggleSwitchFillOn", accent);
        Set("ToggleSwitchFillOnPointerOver", accentLight);
        Set("ToggleSwitchFillOnPressed", accentDark);
        Set("ToggleSwitchStrokeOn", accent);
        Set("ToggleSwitchStrokeOnPointerOver", accentLight);
        Set("SliderTrackValueFill", accent);
        Set("SliderTrackValueFillPointerOver", accentLight);
        Set("SliderThumbBackground", accent);

        Set("AccentBrush", accent);
        Set("AccentDarkBrush", accentDark);
        Set("AccentSoftBrush", accentSoft);
        Set("SidebarItemSelectedBg", accentSoft);
        BreathingBorderManager.NotifyAccentChanged(accentHex);

        Set("StatusSuccess", Color.Parse("#22C55E"));
        Set("StatusDanger", Color.Parse("#DC2626"));
        Set("StatusWarning", Color.Parse("#EAB308"));
        Set("StatusInfo", Color.Parse("#42A5F5"));

        Set("ProtoTcpBg", Color.FromArgb(32, 0x42, 0xA5, 0xF5));
        Set("ProtoTcpText", Color.Parse("#42A5F5"));
        Set("ProtoUdpBg", Color.FromArgb(32, 0x66, 0xBB, 0x6A));
        Set("ProtoUdpText", Color.Parse("#66BB6A"));
        Set("ProtoBothBg", Color.FromArgb(32, accent.R, accent.G, accent.B));
        Set("ProtoBothText", accent);

        Set("DataInText", Color.Parse("#66BB6A"));
        Set("DataOutText", Color.Parse("#42A5F5"));

        if (darkMode)
        {
            Set("WindowBg", Color.Parse("#14141E"));
            Set("AppBg", Color.Parse("#0A0A14"));
            Set("GridBg", Color.Parse("#0A0A14"));
            Set("GridRowAlt", Color.FromArgb(110, 0x12, 0x12, 0x1E));
            Set("SidebarBg", Color.Parse("#0D0D16"));
            Set("SidebarBorder", Color.Parse("#1A1A28"));
            Set("SidebarAdapterBg", Color.Parse("#0A0A12"));
            Set("SidebarSubItemBg", Color.Parse("#08080F"));
            Set("StatsBarBg", Color.Parse("#0C0C16"));
            Set("SearchBarBg", Color.Parse("#0E0E18"));
            Set("InputBg", Color.Parse("#1A1A28"));
            Set("InputBorder", Color.Parse("#2A2A35"));
            Set("CardBg", Color.Parse("#151520"));
            Set("CardBgHover", Color.Parse("#1D1D2C"));
            Set("CardBorder", Color.Parse("#2A2A35"));
            Set("Divider", Color.Parse("#1A1A28"));
            Set("DividerSoft", Color.FromArgb(24, 255, 255, 255));
            Set("TextPrimary", Color.Parse("#FFFFFF"));
            Set("TextSecondary", Color.FromArgb(215, 255, 255, 255));
            Set("TextMuted", Color.FromArgb(160, 255, 255, 255));
            Set("TextFaint", Color.FromArgb(108, 255, 255, 255));
            Set("SidebarItemInactive", Color.FromArgb(175, 255, 255, 255));
            Set("SidebarItemHover", Color.FromArgb(22, 255, 255, 255));
            Set("BottomStatusBg", Color.Parse("#0A0A14"));
            Set("TabInactiveBg", Color.Parse("#151520"));
            Set("TabInactiveBorder", Color.Parse("#2A2A35"));
        }
        else
        {
            Set("WindowBg", Color.Parse("#F5F5F7"));
            Set("AppBg", Color.Parse("#FFFFFF"));
            Set("GridBg", Color.Parse("#FFFFFF"));
            Set("GridRowAlt", Color.FromArgb(140, 0xF0, 0xF0, 0xF4));
            Set("SidebarBg", Color.Parse("#F0F0F3"));
            Set("SidebarBorder", Color.Parse("#D8D8DE"));
            Set("SidebarAdapterBg", Color.Parse("#EAEAEF"));
            Set("SidebarSubItemBg", Color.Parse("#E8E8EC"));
            Set("StatsBarBg", Color.Parse("#EDEDF1"));
            Set("SearchBarBg", Color.Parse("#F2F2F5"));
            Set("InputBg", Color.Parse("#FFFFFF"));
            Set("InputBorder", Color.Parse("#D8D8DE"));
            Set("CardBg", Color.Parse("#FFFFFF"));
            Set("CardBgHover", Color.Parse("#F5F5F7"));
            Set("CardBorder", Color.Parse("#D8D8DE"));
            Set("Divider", Color.Parse("#D8D8DE"));
            Set("DividerSoft", Color.FromArgb(24, 0, 0, 0));
            Set("TextPrimary", Color.Parse("#101018"));
            Set("TextSecondary", Color.FromArgb(220, 16, 16, 24));
            Set("TextMuted", Color.FromArgb(165, 16, 16, 24));
            Set("TextFaint", Color.FromArgb(115, 16, 16, 24));
            Set("SidebarItemInactive", Color.FromArgb(215, 16, 16, 24));
            Set("SidebarItemHover", Color.FromArgb(18, 0, 0, 0));
            Set("BottomStatusBg", Color.Parse("#F0F0F3"));
            Set("TabInactiveBg", Color.Parse("#EAEAEF"));
            Set("TabInactiveBorder", Color.Parse("#D8D8DE"));
        }
    }
}
