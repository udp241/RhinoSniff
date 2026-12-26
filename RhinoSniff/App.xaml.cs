using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Windows;
using RhinoSniff.Classes;
using RhinoSniff.Interfaces;
using RhinoSniff.Models;
using SimpleInjector;

namespace RhinoSniff
{
    public partial class App : Application
    {
        public App()
        {
            DispatcherUnhandledException += (_, args) =>
            {
                try
                {
                    _ = args.Exception.AutoDumpExceptionAsync();
                }
                catch { }
                args.Handled = true;
            };
            AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            {
                if (args.ExceptionObject is Exception ex)
                {
                    try { _ = ex.AutoDumpExceptionAsync(); } catch { }
                }
            };

            Globals.Container.Register<IPacketFilter, PacketFilter>(Lifestyle.Singleton);
            Globals.Container.Register<IThemeUtils, ThemeUtils>(Lifestyle.Singleton);
            Globals.Container.RegisterSingleton<IDiscordPresenceService>(() => new DiscordPresenceService(
                new DiscordPresenceConfiguration
                {
                    ClientId = 1483613332522012864,
                    LargeImageKey = "main",
                    LargeImageText = $"RhinoSniff [version {Assembly.GetExecutingAssembly().GetName().Version}]"
                }));
            Globals.Container.Register<IExportDrawer, ExportDrawer>(Lifestyle.Singleton);
            Globals.Container.Register<IServerSettings, ServerSettings>(Lifestyle.Singleton);
            Globals.Container.Register<IErrorLogging, ErrorLogging>(Lifestyle.Singleton);
            Globals.Container.RegisterSingleton<ICacheManager<List<GeolocationCache>>>(() => new CacheManager<List<GeolocationCache>>(new CacheConfiguration
            {
                FilePath = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    "RhinoSniff", "geo.bin")
            }));
            Globals.Container.Register(() => new HttpClient(), Lifestyle.Singleton);

            Globals.Container.Verify();
            
            Globals.Settings = new Settings();
        }
    }
}
