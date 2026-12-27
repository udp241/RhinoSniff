using RhinoSniff.Core.Interfaces;

namespace RhinoSniff.Platform.Linux;

public sealed class LinuxPlatformServices : IPlatformServices
{
    public string PlatformName => "Linux";
    public IPacketCaptureProvider Capture { get; } = new LinuxPacketCaptureProvider();
    public IArpSpoofProvider Arp { get; } = new LinuxArpSpoofProvider();
    public ITrafficControlProvider TrafficControl { get; } = new LinuxTrafficControlProvider();
    public IHotspotProvider Hotspot { get; } = new LinuxHotspotProvider();
    public IPlatformToolsProvider Tools { get; } = new LinuxPlatformToolsProvider();

    public void Dispose()
    {
        Capture.Dispose();
        Arp.Dispose();
        TrafficControl.Dispose();
    }
}
