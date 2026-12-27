using RhinoSniff.Core.Interfaces;
using RhinoSniff.Platform.Linux;
using RhinoSniff.Platform.Windows;

namespace RhinoSniff.Avalonia.Services;

public static class PlatformFactory
{
    public static IPlatformServices Create()
    {
        if (OperatingSystem.IsWindows())
            return new WindowsPlatformServices();
        return new LinuxPlatformServices();
    }
}
