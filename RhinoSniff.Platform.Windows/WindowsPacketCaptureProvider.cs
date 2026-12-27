using System.Net;
using PacketDotNet;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;
using SharpPcap;
using SharpPcap.LibPcap;

namespace RhinoSniff.Platform.Windows;

public sealed class WindowsPacketCaptureProvider : IPacketCaptureProvider
{
    private ICaptureDevice? _device;
    private HashSet<string> _localIps = new(StringComparer.OrdinalIgnoreCase);

    public bool IsCapturing { get; private set; }
    public AdapterInfo? ActiveAdapter { get; private set; }
    public event Action<PacketSample>? PacketReceived;
    public event Action<string>? StatusChanged;

    public IReadOnlyList<AdapterInfo> ListAdapters()
    {
        var netIfaces = CommonToolsProvider.EnumerateNetworkInterfaces();
        if (!OperatingSystem.IsWindows()) return netIfaces;

        var result = new List<AdapterInfo>();
        try
        {
            foreach (var dev in CaptureDeviceList.Instance)
            {
                var pcap = dev as LibPcapLiveDevice;
                var ipv4 = pcap?.Addresses.FirstOrDefault(a => a.Addr?.ipAddress?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.Addr?.ipAddress?.ToString() ?? "";
                var matched = netIfaces.FirstOrDefault(n => !string.IsNullOrEmpty(ipv4) && n.IpAddress == ipv4)
                              ?? netIfaces.FirstOrDefault(n => dev.Description != null && dev.Description.Contains(n.Description, StringComparison.OrdinalIgnoreCase));

                result.Add(new AdapterInfo
                {
                    Id = dev.Name,
                    Name = matched?.Name ?? dev.Name,
                    Description = dev.Description ?? matched?.Description ?? dev.Name,
                    IpAddress = ipv4.Length > 0 ? ipv4 : (matched?.IpAddress ?? ""),
                    Ipv6Address = matched?.Ipv6Address ?? "",
                    Gateway = matched?.Gateway ?? "",
                    Netmask = matched?.Netmask ?? "",
                    MacAddress = matched?.MacAddress ?? (dev.MacAddress != null ? string.Join(":", dev.MacAddress.GetAddressBytes().Select(b => b.ToString("X2"))) : ""),
                    Speed = matched?.Speed ?? "",
                    Type = matched?.Type ?? "Ethernet",
                    IsUp = matched?.IsUp ?? true,
                    IsLoopback = matched?.IsLoopback ?? dev.Name.Contains("Loopback", StringComparison.OrdinalIgnoreCase)
                });
            }
        }
        catch (Exception ex)
        {
            StatusChanged?.Invoke($"Npcap list warning: {ex.Message}");
            return netIfaces;
        }

        return result.Count > 0 ? result : netIfaces;
    }

    public Task StartCaptureAsync(AdapterInfo adapter, CancellationToken ct = default)
    {
        StopCapture();
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows capture provider only runs on Windows.");

        var dev = CaptureDeviceList.Instance.FirstOrDefault(d => d.Name == adapter.Id)
                  ?? CaptureDeviceList.Instance.FirstOrDefault(d => !string.IsNullOrEmpty(adapter.IpAddress) &&
                      d is LibPcapLiveDevice lp && lp.Addresses.Any(a => a.Addr?.ipAddress?.ToString() == adapter.IpAddress));

        if (dev == null)
            throw new InvalidOperationException($"Adapter not found: {adapter.DisplayName}");

        _localIps = new HashSet<string>(
            ListAdapters().Where(a => !string.IsNullOrEmpty(a.IpAddress)).Select(a => a.IpAddress),
            StringComparer.OrdinalIgnoreCase);

        _device = dev;
        _device.OnPacketArrival += OnPacketArrival;
        _device.Open(DeviceModes.Promiscuous, 250);
        _device.StartCapture();

        ActiveAdapter = adapter;
        IsCapturing = true;
        StatusChanged?.Invoke($"Capturing on {adapter.Name}");
        return Task.CompletedTask;
    }

    public void StopCapture()
    {
        var dev = _device;
        _device = null;
        if (dev != null)
        {
            try { dev.OnPacketArrival -= OnPacketArrival; } catch { }
            try { dev.StopCapture(); } catch { }
            try { dev.Close(); } catch { }
            try { dev.Dispose(); } catch { }
        }
        IsCapturing = false;
        StatusChanged?.Invoke("Stopped");
    }

    public async Task<int> OpenPcapAsync(string filePath, Action<PacketSample> onPacket, CancellationToken ct = default)
    {
        var localIps = new HashSet<string>(
            CommonToolsProvider.EnumerateNetworkInterfaces().Where(a => !string.IsNullOrEmpty(a.IpAddress)).Select(a => a.IpAddress),
            StringComparer.OrdinalIgnoreCase);
        await using var fs = File.OpenRead(filePath);
        return await PcapReader.ReadStreamAsync(fs, localIps, onPacket, ct).ConfigureAwait(false);
    }

    private void OnPacketArrival(object sender, PacketCapture e)
    {
        try
        {
            var raw = e.GetPacket();
            var parsed = Packet.ParsePacket(raw.LinkLayerType, raw.Data);
            var ip = parsed.Extract<IPPacket>();
            if (ip == null) return;

            var tcp = ip.Extract<TcpPacket>();
            var udp = ip.Extract<UdpPacket>();
            if (tcp == null && udp == null) return;

            var srcPort = tcp?.SourcePort ?? udp!.SourcePort;
            var dstPort = tcp?.DestinationPort ?? udp!.DestinationPort;
            var proto = tcp != null ? "TCP" : "UDP";
            var payload = tcp?.PayloadData ?? udp?.PayloadData;

            PacketReceived?.Invoke(new PacketSample
            {
                Timestamp = raw.Timeval.Date.ToUniversalTime(),
                SourceIp = ip.SourceAddress,
                DestIp = ip.DestinationAddress,
                SourcePort = srcPort,
                DestPort = dstPort,
                Protocol = proto,
                Length = raw.Data.Length,
                PayloadLength = payload?.Length ?? 0,
                Payload = payload != null && payload.Length > 0 ? payload.Take(128).ToArray() : null,
                IsOutbound = _localIps.Contains(ip.SourceAddress.ToString())
            });
        }
        catch { }
    }

    public void Dispose() => StopCapture();
}
