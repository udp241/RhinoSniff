using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using RhinoSniff.Avalonia.Services;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Avalonia;

public class App : Application
{
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        var settings = new SettingsService();
        ThemeHelper.Apply(this, settings.Current.DarkMode, settings.Current.AccentColorHex);

        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var platform = PlatformFactory.Create();
            var geo = new GeoIpService();
            var storage = new IpStorageService();
            desktop.MainWindow = new MainWindow(platform, settings, geo, storage);
            desktop.Exit += (_, _) =>
            {
                platform.Dispose();
                geo.Dispose();
            };
        }

        base.OnFrameworkInitializationCompleted();
    }
}
