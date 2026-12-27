using RhinoSniff.Core.Models;

namespace RhinoSniff.Core.Interfaces;

public interface IPacketCaptureProvider : IDisposable
{
    bool IsCapturing { get; }
    AdapterInfo? ActiveAdapter { get; }
    event Action<PacketSample>? PacketReceived;
    event Action<string>? StatusChanged;
    IReadOnlyList<AdapterInfo> ListAdapters();
    Task StartCaptureAsync(AdapterInfo adapter, CancellationToken ct = default);
    void StopCapture();
    Task<int> OpenPcapAsync(string filePath, Action<PacketSample> onPacket, CancellationToken ct = default);
}

public interface IArpSpoofProvider : IDisposable
{
    bool IsRunning { get; }
    bool SupportsActiveSpoof { get; }
    string StatusMessage { get; }
    event Action<string>? StatusChanged;
    Task<ArpGatewayInfo> GetGatewayAsync(AdapterInfo adapter, CancellationToken ct = default);
    Task<IReadOnlyList<ArpTarget>> ScanNeighborsAsync(AdapterInfo adapter, bool deepSweep, CancellationToken ct = default);
    Task<bool> StartAsync(AdapterInfo adapter, ArpGatewayInfo gateway, IReadOnlyList<ArpTarget> targets, bool nullRoute, CancellationToken ct = default);
    void Stop();
}

public interface ITrafficControlProvider : IDisposable
{
    bool IsRunning { get; }
    string StatusMessage { get; }
    event Action<TrafficStats>? StatsUpdated;
    event Action<string>? StatusChanged;
    Task<bool> StartAsync(AdapterInfo adapter, IReadOnlyList<TrafficRule> rules, CancellationToken ct = default);
    Task StopAsync();
    void UpdateRules(IReadOnlyList<TrafficRule> rules);
}

public interface IHotspotProvider
{
    bool IsSupported { get; }
    Task<HotspotStatus> GetStatusAsync(CancellationToken ct = default);
    Task<HotspotStatus> ConfigureAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default);
    Task<HotspotStatus> StartAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default);
    Task<HotspotStatus> StopAsync(CancellationToken ct = default);
    Task<IReadOnlyList<SharedAdapterInfo>> ListAdaptersAsync(CancellationToken ct = default);
    Task<(bool Ok, string Message)> EnableSharingAsync(string publicAdapterId, string privateAdapterId, CancellationToken ct = default);
    Task<(bool Ok, string Message)> DisableSharingAsync(CancellationToken ct = default);
}

public interface IPlatformToolsProvider
{
    IAsyncEnumerable<PingReplyInfo> PingAsync(string target, PingMode mode, int port, int count, int timeoutMs, int payloadSize, CancellationToken ct = default);
    IAsyncEnumerable<string> TracerouteAsync(string target, int maxHops, CancellationToken ct = default);
    IAsyncEnumerable<PortScanResult> PortScanAsync(string target, ScanProtocol protocol, IReadOnlyList<int> ports, int timeoutMs, int concurrency, CancellationToken ct = default);
    Task<string> DnsLookupAsync(string target, CancellationToken ct = default);
    Task<string> SendPacketTestAsync(string target, int port, bool udp, byte[] payload, int count, CancellationToken ct = default);
    Task<IReadOnlyList<AdapterInfo>> GetAdapterDetailsAsync(CancellationToken ct = default);
}

public interface IPlatformServices : IDisposable
{
    string PlatformName { get; }
    IPacketCaptureProvider Capture { get; }
    IArpSpoofProvider Arp { get; }
    ITrafficControlProvider TrafficControl { get; }
    IHotspotProvider Hotspot { get; }
    IPlatformToolsProvider Tools { get; }
}
