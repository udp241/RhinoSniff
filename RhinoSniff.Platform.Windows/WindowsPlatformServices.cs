using RhinoSniff.Core.Interfaces;

namespace RhinoSniff.Platform.Windows;

public sealed class WindowsPlatformServices : IPlatformServices
{
    public string PlatformName => "Windows";
    public IPacketCaptureProvider Capture { get; } = new WindowsPacketCaptureProvider();
    public IArpSpoofProvider Arp { get; } = new WindowsArpSpoofProvider();
    public ITrafficControlProvider TrafficControl { get; } = new WindowsTrafficControlProvider();
    public IHotspotProvider Hotspot { get; } = new WindowsHotspotProvider();
    public IPlatformToolsProvider Tools { get; } = new WindowsPlatformToolsProvider();

    public void Dispose()
    {
        Capture.Dispose();
        Arp.Dispose();
        TrafficControl.Dispose();
    }
}
