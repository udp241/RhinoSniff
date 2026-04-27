using System;
using System.Linq;
using System.Windows;
using MaterialDesignThemes.Wpf;

namespace RhinoSniff.Classes
{


    public static class ThemeManager
    {
        private const string DarkUri = "pack://application:,,,/RhinoSniff;component/Resources/Themes/Dark.xaml";
        private const string LightUri = "pack://application:,,,/RhinoSniff;component/Resources/Themes/Light.xaml";

        public static bool IsDark { get; private set; } = true;

        public static event EventHandler ThemeChanged;


        public static void ApplyTheme(bool darkMode)
        {
            try
            {
                if (Application.Current == null) return;

                var dicts = Application.Current.Resources.MergedDictionaries;
                var targetUri = new Uri(darkMode ? DarkUri : LightUri, UriKind.Absolute);
                var targetLeaf = darkMode ? "Dark.xaml" : "Light.xaml";
                var removeLeaf = darkMode ? "Light.xaml" : "Dark.xaml";


                for (int i = dicts.Count - 1; i >= 0; i--)
                {
                    var s = dicts[i].Source?.OriginalString;
                    if (s != null && s.EndsWith(removeLeaf, StringComparison.OrdinalIgnoreCase))
                        dicts.RemoveAt(i);
                }


                var already = dicts.Any(d =>
                    d.Source?.OriginalString != null &&
                    d.Source.OriginalString.EndsWith(targetLeaf, StringComparison.OrdinalIgnoreCase));
                if (!already)
                {
                    dicts.Add(new ResourceDictionary { Source = targetUri });
                }


                try
                {
                    var paletteHelper = new PaletteHelper();
                    var theme = paletteHelper.GetTheme();
                    theme.SetBaseTheme(darkMode ? Theme.Dark : Theme.Light);
                    paletteHelper.SetTheme(theme);
                }
                catch
                {

                }

                IsDark = darkMode;
                ThemeChanged?.Invoke(null, EventArgs.Empty);
            }
            catch
            {

            }
        }


        public static void Toggle() => ApplyTheme(!IsDark);


        public static void ApplyAccent(string hex)
        {
            try
            {
                if (Application.Current == null || string.IsNullOrWhiteSpace(hex)) return;

                var color = (System.Windows.Media.Color)
                    System.Windows.Media.ColorConverter.ConvertFromString(hex);


                if (color.A == 0) color.A = 0xFF;


                _lastAccentHex = hex;


                BreathingBorderManager.NotifyAccentChanged(hex);

                var accent = new System.Windows.Media.SolidColorBrush(color);
                accent.Freeze();


                var hoverColor = System.Windows.Media.Color.FromArgb(
                    0xFF,
                    (byte)Math.Min(255, color.R + 24),
                    (byte)Math.Min(255, color.G + 24),
                    (byte)Math.Min(255, color.B + 24));
                var accentBright = new System.Windows.Media.SolidColorBrush(hoverColor);
                accentBright.Freeze();


                var labelColor = System.Windows.Media.Color.FromArgb(0xCC, color.R, color.G, color.B);
                var labelBrush = new System.Windows.Media.SolidColorBrush(labelColor);
                labelBrush.Freeze();

                var res = Application.Current.Resources;


                var softColor = System.Windows.Media.Color.FromArgb(0x1A, color.R, color.G, color.B);
                var softBrush = new System.Windows.Media.SolidColorBrush(softColor);
                softBrush.Freeze();


                var overlay = new System.Windows.ResourceDictionary();
                overlay["AccentTealDark"]         = accent;
                overlay["AccentTeal"]             = accentBright;
                overlay["AccentBlue"]             = accent;
                overlay["AccentBlueHover"]        = accentBright;
                overlay["SidebarItemActive"]      = accentBright;
                overlay["SidebarItemSelectedBg"]  = softBrush;
                overlay["InputBorderFocus"]       = accentBright;
                overlay["ProtoBothText"]          = accentBright;
                overlay["ProtoBothBg"]            = softBrush;
                overlay["LabelText"]              = labelBrush;


                overlay["__RhinoSniffAccentOverlay"] = true;


                for (int i = res.MergedDictionaries.Count - 1; i >= 0; i--)
                {
                    var md = res.MergedDictionaries[i];
                    if (md != null && md.Contains("__RhinoSniffAccentOverlay"))
                        res.MergedDictionaries.RemoveAt(i);
                }

                res.MergedDictionaries.Add(overlay);


                try
                {
                    var paletteHelper = new PaletteHelper();
                    var theme = paletteHelper.GetTheme();
                    theme.SetPrimaryColor(color);
                    theme.SetSecondaryColor(color);
                    paletteHelper.SetTheme(theme);
                }
                catch {  }


                try
                {
                    foreach (System.Windows.Window win in Application.Current.Windows)
                    {
                        if (win == null) continue;
                        StampWindowBorder(win);
                    }
                }
                catch {  }
            }
            catch
            {

            }
        }


        private static string _lastAccentHex = null;

        public static void StampWindowBorder(System.Windows.Window window)
        {
            if (window == null || Application.Current == null) return;
            try
            {


                var hex = _lastAccentHex;
                if (string.IsNullOrWhiteSpace(hex)) { hex = Globals.Settings?.AccentColorHex; }
                if (string.IsNullOrWhiteSpace(hex)) { hex = "#00897B"; }

                var color = (System.Windows.Media.Color)
                    System.Windows.Media.ColorConverter.ConvertFromString(hex);
                if (color.A == 0) color.A = 0xFF;


                var breathingColor = BreathingBorderManager.ComputeBreathColor(window);
                var brush = new System.Windows.Media.SolidColorBrush(breathingColor);
                brush.Freeze();

                var border = window.FindName("Border") as System.Windows.Controls.Border;
                if (border != null)
                {
                    border.BorderBrush = brush;
                    border.BorderThickness = new System.Windows.Thickness(3);
                }
            }
            catch
            {
            }
        }


        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<
            System.Windows.Window, object> _hookedWindows = new();


        private static readonly System.Collections.Generic.List<System.WeakReference<System.Windows.Window>>
            _enforcedWindows = new();
        private static bool _renderingHooked;
        private static System.Windows.Media.Color? _expectedBorderColor;


        public static void HookBorderAutoHeal(System.Windows.Window window)
        {
            if (window == null) return;

            if (_hookedWindows.TryGetValue(window, out _)) return;
            _hookedWindows.Add(window, new object());

            void Restamp(object s, object e) { try { StampWindowBorder(window); } catch { } }


            _enforcedWindows.Add(new System.WeakReference<System.Windows.Window>(window));
            if (!_renderingHooked)
            {
                _renderingHooked = true;
                System.Windows.Media.CompositionTarget.Rendering += OnRendering;
            }


            window.Loaded += (s, e) => Restamp(s, e);

            window.StateChanged += (s, e) => Restamp(s, e);

            window.Activated += (s, e) => Restamp(s, e);

            window.Deactivated += (s, e) => Restamp(s, e);

            window.IsVisibleChanged += (s, e) => Restamp(s, e);

            window.SizeChanged += (s, e) => Restamp(s, e);

            window.LocationChanged += (s, e) => Restamp(s, e);

            window.DpiChanged += (s, e) => Restamp(s, e);

            window.ContentRendered += (s, e) => Restamp(s, e);
        }


        private static void OnRendering(object sender, EventArgs e)
        {
            try
            {

                for (int i = _enforcedWindows.Count - 1; i >= 0; i--)
                {
                    if (!_enforcedWindows[i].TryGetTarget(out var win) || win == null)
                    {
                        _enforcedWindows.RemoveAt(i);
                        continue;
                    }
                    var border = win.FindName("Border") as System.Windows.Controls.Border;
                    if (border == null) continue;


                    var expected = BreathingBorderManager.ComputeBreathColor(win);

                    var current = border.BorderBrush as System.Windows.Media.SolidColorBrush;
                    if (current != null && current.Color == expected &&
                        border.BorderThickness.Top == 3)
                        continue;

                    var brush = new System.Windows.Media.SolidColorBrush(expected);
                    brush.Freeze();
                    border.BorderBrush = brush;
                    border.BorderThickness = new System.Windows.Thickness(3);
                }
            }
            catch {  }
        }


        public static void ApplyFont(string fontFamily)
        {
            try
            {
                if (Application.Current == null || string.IsNullOrWhiteSpace(fontFamily)) return;


                System.Windows.Media.FontFamily ff;
                if (string.Equals(fontFamily, "Gotham", System.StringComparison.OrdinalIgnoreCase))
                {
                    ff = new System.Windows.Media.FontFamily(
                        new Uri("pack://application:,,,/RhinoSniff;Component/Resources/Fonts/", UriKind.Absolute),
                        "./#Gotham");
                }
                else
                {
                    ff = new System.Windows.Media.FontFamily(fontFamily);
                }

                Application.Current.Resources["AppFontFamily"] = ff;
            }
            catch { }
        }
    }
}
