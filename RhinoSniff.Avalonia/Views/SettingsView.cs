using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using RhinoSniff.Avalonia.Services;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Avalonia.Views;

public sealed class SettingsView : UserControl
{
    private readonly SettingsService _settings;
    private readonly GeoIpService _geo;
    private readonly Action _onChanged;

    public SettingsView(SettingsService settings, GeoIpService geo, Action onChanged)
    {
        _settings = settings;
        _geo = geo;
        _onChanged = onChanged;
        Margin = new Thickness(18, 16);
        Build();
    }

    private void Build()
    {
        var panel = new StackPanel { Spacing = 12, MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Left };
        panel.Children.Add(UiFactory.PageHeader("Settings", "Appearance, capture preferences, GeoIP cache, and platform config paths."));

        var darkToggle = new CheckBox { Content = "Dark Mode", IsChecked = _settings.Current.DarkMode };
        darkToggle.IsCheckedChanged += (_, _) =>
        {
            _settings.Current.DarkMode = darkToggle.IsChecked == true;
            _settings.Save();
            ApplyTheme();
            Build();
        };

        var swatchRow = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var (name, hex) in ThemePalette.AccentPresets)
        {
            var c = Color.Parse(hex);
            var btn = new Button
            {
                Content = name,
                Margin = new Thickness(0, 0, 6, 6),
                Padding = new Thickness(10, 5),
                CornerRadius = new CornerRadius(5),
                Background = new SolidColorBrush(Color.FromArgb(40, c.R, c.G, c.B)),
                BorderBrush = new SolidColorBrush(c),
                BorderThickness = new Thickness(_settings.Current.AccentColorHex.Equals(hex, StringComparison.OrdinalIgnoreCase) ? 2 : 1),
                Foreground = new SolidColorBrush(c),
                FontSize = 11
            };
            btn.Click += (_, _) =>
            {
                _settings.Current.AccentColorHex = hex;
                _settings.Save();
                ApplyTheme();
                Build();
            };
            swatchRow.Children.Add(btn);
        }

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 10,
            Children = { UiFactory.FieldLabel("Appearance"), darkToggle, UiFactory.FieldLabel("Accent Color"), swatchRow }
        }, new Thickness(14)));

        var geoCheck = new CheckBox { Content = "Auto GeoIP / ISP lookup for public IPs", IsChecked = _settings.Current.Geolocate };
        geoCheck.IsCheckedChanged += (_, _) => { _settings.Current.Geolocate = geoCheck.IsChecked == true; _settings.Save(); _onChanged(); };
        var flagsCheck = new CheckBox { Content = "Show country flags", IsChecked = _settings.Current.ShowFlags };
        flagsCheck.IsCheckedChanged += (_, _) => { _settings.Current.ShowFlags = flagsCheck.IsChecked == true; _settings.Save(); _onChanged(); };
        var remIfCheck = new CheckBox { Content = "Remember selected adapter", IsChecked = _settings.Current.RememberInterface };
        remIfCheck.IsCheckedChanged += (_, _) => { _settings.Current.RememberInterface = remIfCheck.IsChecked == true; _settings.Save(); };
        var labelsCheck = new CheckBox { Content = "Enable IP labels", IsChecked = _settings.Current.EnableLabels };
        labelsCheck.IsCheckedChanged += (_, _) => { _settings.Current.EnableLabels = labelsCheck.IsChecked == true; _settings.Save(); _onChanged(); };

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 8,
            Children = { UiFactory.FieldLabel("Capture & Display"), geoCheck, flagsCheck, remIfCheck, labelsCheck }
        }, new Thickness(14)));

        var cacheText = new TextBlock { Text = $"Cached GeoIP entries: {_geo.CacheCount}", Foreground = UiFactory.Res("TextSecondary", "#D1D5DB"), FontSize = 11.5 };
        var clearCache = new Button { Content = "Clear GeoIP Cache", HorizontalAlignment = HorizontalAlignment.Left };
        clearCache.Classes.Add("ghost");
        clearCache.Click += (_, _) => { _geo.ClearCache(); cacheText.Text = "Cached GeoIP entries: 0"; };

        panel.Children.Add(UiFactory.Card(new StackPanel
        {
            Spacing = 8,
            Children =
            {
                UiFactory.FieldLabel("Storage"),
                new TextBlock { Text = $"Config directory: {AppPaths.DataDir}", FontSize = 11.5, Foreground = UiFactory.Res("TextMuted", "#9CA3AF") },
                cacheText,
                clearCache
            }
        }, new Thickness(14)));

        Content = new ScrollViewer { Content = panel };
    }

    private void ApplyTheme()
    {
        if (Application.Current != null)
            ThemeHelper.Apply(Application.Current, _settings.Current.DarkMode, _settings.Current.AccentColorHex);
        _onChanged();
    }
}
