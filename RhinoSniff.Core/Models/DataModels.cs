using System.ComponentModel;
using System.Net;
using Newtonsoft.Json;
using Newtonsoft.Json.Converters;

namespace RhinoSniff.Core.Models;

public class AdapterInfo
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string IpAddress { get; set; } = "";
    public string Ipv6Address { get; set; } = "";
    public string MacAddress { get; set; } = "";
    public string Gateway { get; set; } = "";
    public string Netmask { get; set; } = "";
    public string Speed { get; set; } = "";
    public string Type { get; set; } = "";
    public bool IsUp { get; set; }
    public bool IsLoopback { get; set; }

    public string DisplayName
    {
        get
        {
            var desc = string.IsNullOrWhiteSpace(Description) || Description == Name ? Name : $"{Name} — {Description}";
            return string.IsNullOrWhiteSpace(IpAddress) ? desc : $"{desc} ({IpAddress})";
        }
    }

    public override string ToString() => DisplayName;
}

public class SharedAdapterInfo
{
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string Id { get; set; } = "";
    public bool SharingEnabled { get; set; }
    public int? SharingRole { get; set; }
    public bool IsActive { get; set; }

    public string Display => string.IsNullOrWhiteSpace(Description) || Description == Name ? Name : $"{Name} — {Description}";
    public string RoleDisplay => SharingEnabled ? (SharingRole == 0 ? "Public" : SharingRole == 1 ? "Private" : "Shared") : "—";
    public string StatusDisplay => IsActive ? "Active" : "Idle";
    public override string ToString() => Display;
}

public class PacketSample
{
    public DateTime Timestamp { get; init; } = DateTime.UtcNow;
    public IPAddress SourceIp { get; init; } = IPAddress.None;
    public IPAddress DestIp { get; init; } = IPAddress.None;
    public ushort SourcePort { get; init; }
    public ushort DestPort { get; init; }
    public string Protocol { get; init; } = "UDP";
    public int Length { get; init; }
    public int PayloadLength { get; init; }
    public byte[]? Payload { get; init; }
    public byte[]? RawFrame { get; init; }
    public int LinkType { get; init; }
    public bool IsOutbound { get; init; }
}

public class FlowPacketRecord
{
    public DateTime Timestamp { get; init; }
    public string Direction { get; init; } = "IN";
    public string Protocol { get; init; } = "UDP";
    public ushort SourcePort { get; init; }
    public ushort DestPort { get; init; }
    public int Length { get; init; }
    public int PayloadLength { get; init; }
    public string HexPreview { get; init; } = "";
    public string AsciiPreview { get; init; } = "";
    public string TimeText => Timestamp.ToLocalTime().ToString("HH:mm:ss.fff");
}

public class CaptureRow : INotifyPropertyChanged
{
    private const int MaxRecentPackets = 150;

    private string _portsText = "";
    private string _country = "";
    private string _countryCode = "";
    private string _city = "";
    private string _region = "";
    private string _isp = "";
    private string _protocol = "UDP";
    private long _packets;
    private long _bytesIn;
    private long _bytesOut;
    private double _packetsBarWidth;
    private DateTime _lastSeen = DateTime.UtcNow;
    private string _lastSeenText = "now";
    private string _label = "";
    private string _packetType = "";
    private bool _isFiltered;
    private bool _isDimmed;
    private bool _geoRequested;

    public event PropertyChangedEventHandler? PropertyChanged;

    public string IpAddress { get; init; } = "";
    public HashSet<ushort> Ports { get; } = new();
    public bool HasTcp { get; set; }
    public bool HasUdp { get; set; }
    public bool MatchPacketFilter { get; set; }
    public bool MatchPlayStation { get; set; }
    public bool MatchXbox { get; set; }
    public DateTime FirstSeen { get; init; } = DateTime.UtcNow;
    public List<FlowPacketRecord> RecentPackets { get; } = new();

    public bool GeoRequested
    {
        get => _geoRequested;
        set => _geoRequested = value;
    }

    public string PortsText
    {
        get => _portsText;
        set { if (_portsText != value) { _portsText = value; OnChanged(nameof(PortsText)); } }
    }

    public string Country
    {
        get => _country;
        set { if (_country != value) { _country = value; OnChanged(nameof(Country)); } }
    }

    public string CountryCode
    {
        get => _countryCode;
        set { if (_countryCode != value) { _countryCode = value; OnChanged(nameof(CountryCode)); } }
    }

    public string City
    {
        get => _city;
        set { if (_city != value) { _city = value; OnChanged(nameof(City)); } }
    }

    public string Region
    {
        get => _region;
        set { if (_region != value) { _region = value; OnChanged(nameof(Region)); } }
    }

    public string Isp
    {
        get => _isp;
        set { if (_isp != value) { _isp = value; OnChanged(nameof(Isp)); } }
    }

    public string Protocol
    {
        get => _protocol;
        set { if (_protocol != value) { _protocol = value; OnChanged(nameof(Protocol)); } }
    }

    public long Packets
    {
        get => _packets;
        set { if (_packets != value) { _packets = value; OnChanged(nameof(Packets)); } }
    }

    public double PacketsBarWidth
    {
        get => _packetsBarWidth;
        set { if (Math.Abs(_packetsBarWidth - value) > 0.1) { _packetsBarWidth = value; OnChanged(nameof(PacketsBarWidth)); } }
    }

    public long BytesIn
    {
        get => _bytesIn;
        set
        {
            if (_bytesIn != value)
            {
                _bytesIn = value;
                OnChanged(nameof(BytesIn));
                OnChanged(nameof(DataInText));
            }
        }
    }

    public long BytesOut
    {
        get => _bytesOut;
        set
        {
            if (_bytesOut != value)
            {
                _bytesOut = value;
                OnChanged(nameof(BytesOut));
                OnChanged(nameof(DataOutText));
            }
        }
    }

    public string DataInText => FormatBytes(_bytesIn);
    public string DataOutText => FormatBytes(_bytesOut);

    public DateTime LastSeen
    {
        get => _lastSeen;
        set { _lastSeen = value; UpdateLastSeenText(); }
    }

    public string LastSeenText
    {
        get => _lastSeenText;
        private set { if (_lastSeenText != value) { _lastSeenText = value; OnChanged(nameof(LastSeenText)); } }
    }

    public string Label
    {
        get => _label;
        set { if (_label != value) { _label = value; OnChanged(nameof(Label)); } }
    }

    public string PacketType
    {
        get => _packetType;
        set { if (_packetType != value) { _packetType = value; OnChanged(nameof(PacketType)); } }
    }

    public bool IsFiltered
    {
        get => _isFiltered;
        set { if (_isFiltered != value) { _isFiltered = value; OnChanged(nameof(IsFiltered)); } }
    }

    public bool IsDimmed
    {
        get => _isDimmed;
        set { if (_isDimmed != value) { _isDimmed = value; OnChanged(nameof(IsDimmed)); } }
    }

    public void AddRecentPacket(PacketSample pkt)
    {
        if (RecentPackets.Count >= MaxRecentPackets)
            RecentPackets.RemoveAt(0);
        var payload = pkt.Payload;
        var hex = payload is { Length: > 0 } ? BitConverter.ToString(payload, 0, Math.Min(payload.Length, 48)).Replace('-', ' ') : "";
        var ascii = "";
        if (payload is { Length: > 0 })
        {
            var n = Math.Min(payload.Length, 48);
            var chars = new char[n];
            for (var i = 0; i < n; i++)
                chars[i] = payload[i] >= 32 && payload[i] <= 126 ? (char)payload[i] : '.';
            ascii = new string(chars);
        }
        RecentPackets.Add(new FlowPacketRecord
        {
            Timestamp = pkt.Timestamp,
            Direction = pkt.IsOutbound ? "OUT" : "IN",
            Protocol = pkt.Protocol,
            SourcePort = pkt.SourcePort,
            DestPort = pkt.DestPort,
            Length = pkt.Length,
            PayloadLength = pkt.PayloadLength,
            HexPreview = hex,
            AsciiPreview = ascii
        });
    }

    public void UpdatePortsText()
    {
        if (Ports.Count == 0) { PortsText = ""; return; }
        var ordered = Ports.OrderBy(p => p).Take(6).Select(p => p.ToString());
        PortsText = Ports.Count > 6 ? $"{string.Join(", ", ordered)} +{Ports.Count - 6}" : string.Join(", ", ordered);
    }

    public void RefreshDisplay()
    {
        OnChanged(nameof(PortsText));
        OnChanged(nameof(Protocol));
        OnChanged(nameof(Packets));
        OnChanged(nameof(DataInText));
        OnChanged(nameof(DataOutText));
        OnChanged(nameof(Country));
        OnChanged(nameof(City));
        OnChanged(nameof(Region));
        OnChanged(nameof(Isp));
        OnChanged(nameof(PacketType));
        OnChanged(nameof(Label));
        OnChanged(nameof(LastSeenText));
        OnChanged(nameof(PacketsBarWidth));
    }

    public void UpdateLastSeenText()
    {
        var secs = (int)(DateTime.UtcNow - _lastSeen).TotalSeconds;
        LastSeenText = secs switch
        {
            <= 1 => "now",
            < 60 => $"{secs}s",
            < 3600 => $"{secs / 60}m",
            _ => $"{secs / 3600}h"
        };
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024.0):F2} MB";
        return $"{bytes / (1024.0 * 1024.0 * 1024.0):F2} GB";
    }

    private void OnChanged(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public class GeolocationResponse
{
    [JsonProperty("query")] public string Query { get; set; } = "";
    [JsonProperty("status")] public string Status { get; set; } = "";
    [JsonProperty("as")] public string Asn { get; set; } = "";
    [JsonProperty("city")] public string City { get; set; } = "";
    [JsonProperty("continent")] public string Continent { get; set; } = "";
    [JsonProperty("country")] public string Country { get; set; } = "";
    [JsonProperty("countryCode")] public string CountryCode { get; set; } = "";
    [JsonProperty("reverse")] public string Hostname { get; set; } = "";
    [JsonProperty("hosting")] public bool IsHosting { get; set; }
    [JsonProperty("mobile")] public bool IsHotspot { get; set; }
    [JsonProperty("isp")] public string Isp { get; set; } = "";
    [JsonProperty("proxy")] public bool IsProxy { get; set; }
    [JsonProperty("lat")] public string Latitude { get; set; } = "";
    [JsonProperty("lon")] public string Longitude { get; set; } = "";
    [JsonProperty("org")] public string Organization { get; set; } = "";
    [JsonProperty("regionName")] public string Region { get; set; } = "";
    [JsonProperty("timezone")] public string Timezone { get; set; } = "";
    [JsonProperty("zip")] public string Zip { get; set; } = "";
}

public class GeolocationCache : GeolocationResponse
{
    [JsonProperty("ip")] public string IpAddress { get; set; } = "";
    [JsonProperty("cachedUtc")] public DateTime CachedUtc { get; set; } = DateTime.UtcNow;
}

public class IpStorageEntry
{
    [JsonProperty("ip")] public string Ip { get; set; } = "";
    [JsonProperty("comment")] public string Comment { get; set; } = "";
    [JsonProperty("createdUtc")] public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    [JsonIgnore] public string CreatedDisplay => CreatedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
}

public class LabelEntry
{
    [JsonProperty("ip")] public string Ip { get; set; } = "";
    [JsonProperty("label")] public string Text { get; set; } = "";
}

public class CustomFilter
{
    [JsonProperty("Name")] public string Name { get; set; } = "";
    [JsonProperty("MinPort")] public ushort MinPort { get; set; }
    [JsonProperty("MaxPort")] public ushort MaxPort { get; set; }
    [JsonProperty("UdpOnly")] public bool UdpOnly { get; set; } = true;
    public override string ToString() => $"{Name} ({(UdpOnly ? "UDP" : "ANY")} {MinPort}-{MaxPort})";
}

public class UserFilter
{
    [JsonProperty("Id")] public Guid Id { get; set; } = Guid.NewGuid();
    [JsonProperty("Source")] public UserFilterSource Source { get; set; } = UserFilterSource.Local;
    [JsonProperty("Name")] public string Name { get; set; } = "";
    [JsonProperty("Description")] public string Description { get; set; } = "";
    [JsonProperty("Author")] public string Author { get; set; } = "local";
    [JsonProperty("Action")] public FilterAction Action { get; set; } = FilterAction.Highlight;
    [JsonProperty("Protocol")] public FilterProtocol Protocol { get; set; } = FilterProtocol.Udp;
    [JsonProperty("ConnectionType")] public UserFilterConnectionType ConnectionType { get; set; } = UserFilterConnectionType.None;
    [JsonProperty("IsActive")] public bool IsActive { get; set; } = true;
    [JsonProperty("IpCidrs")] public List<string> IpCidrs { get; set; } = new();
    [JsonProperty("Countries")] public List<string> Countries { get; set; } = new();
    [JsonProperty("Isps")] public List<string> Isps { get; set; } = new();
    [JsonProperty("BytesPatternsHex")] public List<string> BytesPatternsHex { get; set; } = new();
    [JsonProperty("PortStart")] public int PortStart { get; set; } = 0;
    [JsonProperty("PortEnd")] public int PortEnd { get; set; } = 65535;
    [JsonProperty("LenMin")] public int LenMin { get; set; } = 0;
    [JsonProperty("LenMax")] public int LenMax { get; set; } = 65535;
    [JsonProperty("CreatedAt")] public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public class ArpTarget
{
    public string Ip { get; set; } = "";
    public string Mac { get; set; } = "";
    public string Hostname { get; set; } = "";
    public bool Selected { get; set; }
    public string State { get; set; } = "";
}

public class ArpGatewayInfo
{
    public string? GatewayIp { get; set; }
    public string? GatewayMac { get; set; }
    public string? LocalIp { get; set; }
    public string? LocalMac { get; set; }
    public string? InterfaceName { get; set; }
}

[JsonConverter(typeof(StringEnumConverter))]
public enum TrafficTargetMode { AllTraffic, SpecificIPs, Filter }

[JsonConverter(typeof(StringEnumConverter))]
public enum TrafficAction { Drop, Lag, Throttle, Reorder, Duplicate }

[JsonConverter(typeof(StringEnumConverter))]
public enum TrafficProtocol { Any, TCP, UDP }

[JsonConverter(typeof(StringEnumConverter))]
public enum TrafficDirection { Both, Inbound, Outbound }

public class PortEntry
{
    [JsonProperty("Min")] public ushort MinPort { get; set; }
    [JsonProperty("Max")] public ushort MaxPort { get; set; }

    public PortEntry() { }
    public PortEntry(ushort single) { MinPort = single; MaxPort = single; }
    public PortEntry(ushort min, ushort max) { MinPort = min; MaxPort = max; }

    public bool IsSingle => MinPort == MaxPort;
    public bool Contains(ushort port) => port >= MinPort && port <= MaxPort;
    public override string ToString() => IsSingle ? MinPort.ToString() : $"{MinPort}-{MaxPort}";

    public static PortEntry? TryParse(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        s = s.Trim();
        var dash = s.IndexOf('-');
        if (dash < 0) return ushort.TryParse(s, out var p) ? new PortEntry(p) : null;
        if (ushort.TryParse(s[..dash], out var lo) && ushort.TryParse(s[(dash + 1)..], out var hi) && lo <= hi)
            return new PortEntry(lo, hi);
        return null;
    }
}

public class TrafficRule
{
    [JsonProperty("Name")] public string Name { get; set; } = "";
    [JsonProperty("Enabled")] public bool Enabled { get; set; } = true;
    [JsonProperty("TargetMode")] public TrafficTargetMode TargetMode { get; set; } = TrafficTargetMode.AllTraffic;
    [JsonProperty("TargetIPs")] public List<string> TargetIPs { get; set; } = new();
    [JsonProperty("FilterPreset")] public FilterPreset FilterPreset { get; set; } = FilterPreset.None;
    [JsonProperty("Ports")] public List<PortEntry> Ports { get; set; } = new();
    [JsonProperty("Protocol")] public TrafficProtocol Protocol { get; set; } = TrafficProtocol.Any;
    [JsonProperty("Direction")] public TrafficDirection Direction { get; set; } = TrafficDirection.Both;
    [JsonProperty("Action")] public TrafficAction Action { get; set; } = TrafficAction.Lag;
    [JsonProperty("ChancePercent")] public double ChancePercent { get; set; } = 100;
    [JsonProperty("DelayMs")] public int DelayMs { get; set; } = 150;
    [JsonProperty("JitterMs")] public int JitterMs { get; set; } = 0;
    [JsonProperty("ThrottleKbps")] public int ThrottleKbps { get; set; } = 128;
    [JsonProperty("DuplicateCount")] public int DuplicateCount { get; set; } = 1;
    [JsonProperty("BurstEnabled")] public bool BurstEnabled { get; set; }
    [JsonProperty("BurstOnMs")] public int BurstOnMs { get; set; } = 500;
    [JsonProperty("BurstOffMs")] public int BurstOffMs { get; set; } = 2000;
    [JsonProperty("ReorderPercent")] public int ReorderPercent { get; set; } = 50;
    [JsonProperty("ReorderWindowMs")] public int ReorderWindowMs { get; set; } = 100;
    [JsonProperty("DuplicatePercent")] public int DuplicatePercent { get; set; } = 100;
    [JsonProperty("DuplicateDelayMs")] public int DuplicateDelayMs { get; set; }

    [JsonIgnore]
    public string TargetDisplay => TargetMode switch
    {
        TrafficTargetMode.AllTraffic => "All IPs",
        TrafficTargetMode.SpecificIPs => TargetIPs.Count == 1 ? TargetIPs[0] : $"{TargetIPs.Count} IPs",
        TrafficTargetMode.Filter => FilterRegistry.Get(FilterPreset).DisplayName,
        _ => "All IPs"
    };

    [JsonIgnore]
    public string PortsDisplay => Ports.Count == 0 ? "All" : string.Join(", ", Ports);

    public string Summary => Action switch
    {
        TrafficAction.Drop => $"Drop {ChancePercent:0}%",
        TrafficAction.Lag => $"Lag {DelayMs}ms{(JitterMs > 0 ? $" ±{JitterMs}ms" : "")}",
        TrafficAction.Throttle => $"Throttle {ThrottleKbps} kbps",
        TrafficAction.Reorder => $"Reorder {ChancePercent:0}%",
        TrafficAction.Duplicate => $"Duplicate x{DuplicateCount}",
        _ => Action.ToString()
    };
}

public class TrafficStats
{
    public long Processed { get; init; }
    public long Dropped { get; init; }
    public long Delayed { get; init; }
    public long Reordered { get; init; }
    public long Duplicated { get; init; }
    public long Throttled { get; init; }
}

public class PingReplyInfo
{
    public int Sequence { get; init; }
    public bool Success { get; init; }
    public string Address { get; init; } = "";
    public long ElapsedMs { get; init; }
    public int Ttl { get; init; }
    public string Status { get; init; } = "";
}

public class PortScanResult
{
    public int Port { get; init; }
    public string Proto { get; init; } = "TCP";
    public string Service { get; init; } = "";
    public long ElapsedMs { get; init; }
    public string State { get; init; } = "Open";
    public string ElapsedText => $"{ElapsedMs} ms";
}

public class HotspotStatus
{
    public bool IsSupported { get; init; }
    public bool IsRunning { get; init; }
    public string Ssid { get; init; } = "";
    public string Passphrase { get; init; } = "";
    public string InterfaceName { get; init; } = "";
    public string IpAddress { get; init; } = "";
    public int ConnectedClients { get; init; }
    public string Message { get; init; } = "";
}

public class AppSettings
{
    [JsonProperty("DarkMode")] public bool DarkMode { get; set; } = true;
    [JsonProperty("AccentColorHex")] public string AccentColorHex { get; set; } = "#00BFA5";
    [JsonProperty("ColorType")] public ColorType ColorType { get; set; } = ColorType.Teal;
    [JsonProperty("FontFamily")] public string FontFamily { get; set; } = "Inter";
    [JsonProperty("Background")] public string BackgroundPath { get; set; } = "";
    [JsonProperty("Geolocate")] public bool Geolocate { get; set; } = true;
    [JsonProperty("ShowFlags")] public bool ShowFlags { get; set; } = true;
    [JsonProperty("ShowUdpPackets")] public bool ShowUdpPackets { get; set; } = true;
    [JsonProperty("ShowTcpPackets")] public bool ShowTcpPackets { get; set; } = true;
    [JsonProperty("ShowOtherInfoTab")] public bool ShowOtherInfoTab { get; set; } = true;
    [JsonProperty("RememberInterface")] public bool RememberInterface { get; set; } = true;
    [JsonProperty("InterfaceName")] public string? InterfaceName { get; set; }
    [JsonProperty("SidebarCollapsed")] public bool SidebarCollapsed { get; set; }
    [JsonProperty("AutoRemoveInactive")] public bool AutoRemoveInactive { get; set; }
    [JsonProperty("HideInvalidInterfaces")] public bool HideInterfaces { get; set; }
    [JsonProperty("AutoDetectInterfaces")] public bool AutoDetectInterfaces { get; set; } = true;
    [JsonProperty("NetworkInspectMode")] public bool NetworkInspectMode { get; set; } = true;
    [JsonProperty("DisableRemoteNetworkWarning")] public bool DisableRemoteNetworkWarning { get; set; }
    [JsonProperty("EnableNotifications")] public bool EnableNotifications { get; set; } = true;
    [JsonProperty("AutoSaveCapture")] public bool AutoSaveCapture { get; set; }
    [JsonProperty("SoundAlerts")] public bool SoundAlerts { get; set; }
    [JsonProperty("AutoShowPanel")] public bool AutoShowPanel { get; set; } = true;
    [JsonProperty("PacketAnalyser")] public bool PacketAnalyser { get; set; } = true;
    [JsonProperty("HardwareAccel")] public bool HardwareAccel { get; set; } = true;
    [JsonProperty("EnableLabels")] public bool EnableLabels { get; set; } = true;
    [JsonProperty("Labels")] public List<LabelEntry> Labels { get; set; } = new();
    [JsonProperty("Ports")] public List<ushort> Ports { get; set; } = new();
    [JsonProperty("PortsInverse")] public bool PortsInverse { get; set; }
    [JsonProperty("ActiveGameFilters")] public List<FilterPreset> ActiveGameFilters { get; set; } = new();
    [JsonProperty("FilterActions")] public Dictionary<FilterPreset, FilterAction> FilterActions { get; set; } = new();
    [JsonProperty("CustomFilters")] public List<CustomFilter> CustomFilters { get; set; } = new();
    [JsonProperty("UserFilters")] public List<UserFilter> UserFilters { get; set; } = new();
    [JsonProperty("IspFilters")] public List<string> IspFilters { get; set; } = new();
    [JsonProperty("IspFilterBehavior")] public IspFilterBehavior IspFilterBehavior { get; set; } = IspFilterBehavior.Hide;
    [JsonProperty("HiddenIsps")] public List<string> HiddenIsps { get; set; } = new();
    [JsonProperty("DeviceFilterIps")] public List<string> DeviceFilterIps { get; set; } = new();
    [JsonProperty("TrafficRules")] public List<TrafficRule> TrafficRules { get; set; } = new();
    [JsonProperty("Hotkeys")] public Dictionary<string, string> Hotkeys { get; set; } = new();
    [JsonProperty("MaxPacketsInMemory")] public int MaxPacketsInMemory { get; set; } = 10000;
    [JsonProperty("CaptureBufferSizeKb")] public int CaptureBufferSizeKb { get; set; } = 1024;
    [JsonProperty("TopMost")] public bool TopMost { get; set; }
    [JsonProperty("DiscordStatus")] public bool DiscordStatus { get; set; } = true;
}

public static class ThemePalette
{
    public static readonly (string Name, string Hex)[] AccentPresets =
    {
        ("Cyan", "#06B6D4"),
        ("Blue", "#2563EB"),
        ("Purple", "#8B5CF6"),
        ("Pink", "#EC4899"),
        ("Red", "#DC2626"),
        ("Orange", "#F97316"),
        ("Yellow", "#EAB308"),
        ("Green", "#22C55E"),
        ("Teal", "#00BFA5")
    };
}
