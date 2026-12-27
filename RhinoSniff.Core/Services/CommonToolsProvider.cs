using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Core.Services;

public abstract class CommonToolsProvider : IPlatformToolsProvider
{
    public async IAsyncEnumerable<PingReplyInfo> PingAsync(
        string target, PingMode mode, int port, int count, int timeoutMs, int payloadSize,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        var host = PacketMatcher.NormalizeHost(target);
        var ip = await ResolveHostAsync(host, ct).ConfigureAwait(false);
        if (ip == null)
        {
            yield return new PingReplyInfo { Sequence = 1, Success = false, Address = host, Status = "DNS lookup failed" };
            yield break;
        }

        var payload = new byte[Math.Clamp(payloadSize, 1, 1400)];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)('a' + (i % 26));

        var limit = count <= 0 ? int.MaxValue : count;
        for (int seq = 1; seq <= limit && !ct.IsCancellationRequested; seq++)
        {
            var reply = mode switch
            {
                PingMode.Tcp => await TcpPingOnceAsync(ip, port, seq, timeoutMs, ct).ConfigureAwait(false),
                PingMode.Udp => await UdpPingOnceAsync(ip, port, seq, timeoutMs, payload, ct).ConfigureAwait(false),
                _ => await IcmpPingOnceAsync(ip, seq, timeoutMs, payload).ConfigureAwait(false)
            };
            yield return reply;
            if (seq < limit)
            {
                try { await Task.Delay(1000, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { yield break; }
            }
        }
    }

    private static async Task<PingReplyInfo> IcmpPingOnceAsync(IPAddress ip, int seq, int timeoutMs, byte[] payload)
    {
        using var pinger = new Ping();
        var sw = Stopwatch.StartNew();
        try
        {
            var r = await pinger.SendPingAsync(ip, timeoutMs, payload).ConfigureAwait(false);
            sw.Stop();
            return new PingReplyInfo
            {
                Sequence = seq,
                Success = r.Status == IPStatus.Success,
                Address = r.Address?.ToString() ?? ip.ToString(),
                ElapsedMs = r.Status == IPStatus.Success ? r.RoundtripTime : sw.ElapsedMilliseconds,
                Ttl = r.Options?.Ttl ?? 0,
                Status = r.Status.ToString()
            };
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new PingReplyInfo { Sequence = seq, Success = false, Address = ip.ToString(), ElapsedMs = sw.ElapsedMilliseconds, Status = ex.Message };
        }
    }

    private static async Task<PingReplyInfo> TcpPingOnceAsync(IPAddress ip, int port, int seq, int timeoutMs, CancellationToken ct)
    {
        using var client = new TcpClient(ip.AddressFamily);
        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            await client.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);
            sw.Stop();
            return new PingReplyInfo { Sequence = seq, Success = true, Address = $"{ip}:{port}", ElapsedMs = sw.ElapsedMilliseconds, Status = "Open" };
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            return new PingReplyInfo { Sequence = seq, Success = false, Address = $"{ip}:{port}", ElapsedMs = sw.ElapsedMilliseconds, Status = "TimedOut" };
        }
        catch (SocketException ex)
        {
            sw.Stop();
            return new PingReplyInfo { Sequence = seq, Success = false, Address = $"{ip}:{port}", ElapsedMs = sw.ElapsedMilliseconds, Status = ex.SocketErrorCode.ToString() };
        }
    }

    private static async Task<PingReplyInfo> UdpPingOnceAsync(IPAddress ip, int port, int seq, int timeoutMs, byte[] payload, CancellationToken ct)
    {
        using var udp = new UdpClient(ip.AddressFamily);
        udp.Connect(ip, port);
        var sw = Stopwatch.StartNew();
        try
        {
            await udp.SendAsync(payload, ct).ConfigureAwait(false);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
            sw.Stop();
            return new PingReplyInfo { Sequence = seq, Success = true, Address = $"{ip}:{port}", ElapsedMs = sw.ElapsedMilliseconds, Status = "Reply" };
        }
        catch (SocketException ex)
        {
            sw.Stop();
            var label = ex.SocketErrorCode == SocketError.ConnectionReset ? "Unreachable" : ex.SocketErrorCode.ToString();
            return new PingReplyInfo { Sequence = seq, Success = false, Address = $"{ip}:{port}", ElapsedMs = sw.ElapsedMilliseconds, Status = label };
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            return new PingReplyInfo { Sequence = seq, Success = false, Address = $"{ip}:{port}", ElapsedMs = sw.ElapsedMilliseconds, Status = "No reply" };
        }
    }

    public abstract IAsyncEnumerable<string> TracerouteAsync(string target, int maxHops, CancellationToken ct = default);

    public async IAsyncEnumerable<PortScanResult> PortScanAsync(
        string target, ScanProtocol protocol, IReadOnlyList<int> ports, int timeoutMs, int concurrency,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        var host = PacketMatcher.NormalizeHost(target);
        var ip = await ResolveHostAsync(host, ct).ConfigureAwait(false);
        if (ip == null) yield break;

        var channel = System.Threading.Channels.Channel.CreateUnbounded<PortScanResult>();
        var sem = new SemaphoreSlim(Math.Clamp(concurrency, 1, 256));

        var producer = Task.Run(async () =>
        {
            var tasks = ports.Select(async port =>
            {
                await sem.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if (ct.IsCancellationRequested) return;
                    var sw = Stopwatch.StartNew();
                    if (protocol == ScanProtocol.Tcp)
                    {
                        using var tcp = new TcpClient(ip.AddressFamily);
                        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        cts.CancelAfter(timeoutMs);
                        try
                        {
                            await tcp.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);
                            sw.Stop();
                            await channel.Writer.WriteAsync(new PortScanResult
                            {
                                Port = port, Proto = "TCP", Service = ServiceHints.Lookup(port),
                                ElapsedMs = sw.ElapsedMilliseconds, State = "Open"
                            }, ct).ConfigureAwait(false);
                        }
                        catch { }
                    }
                    else
                    {
                        using var udp = new UdpClient(ip.AddressFamily);
                        udp.Connect(ip, port);
                        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        cts.CancelAfter(timeoutMs);
                        try
                        {
                            await udp.SendAsync(new byte[] { 0x00 }, cts.Token).ConfigureAwait(false);
                            await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
                            sw.Stop();
                            await channel.Writer.WriteAsync(new PortScanResult
                            {
                                Port = port, Proto = "UDP", Service = ServiceHints.Lookup(port),
                                ElapsedMs = sw.ElapsedMilliseconds, State = "Open"
                            }, ct).ConfigureAwait(false);
                        }
                        catch { }
                    }
                }
                finally
                {
                    sem.Release();
                }
            }).ToList();

            try { await Task.WhenAll(tasks).ConfigureAwait(false); } catch { }
            channel.Writer.TryComplete();
        }, ct);

        await foreach (var item in channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            yield return item;

        await producer.ConfigureAwait(false);
    }

    public async Task<string> DnsLookupAsync(string target, CancellationToken ct = default)
    {
        var host = PacketMatcher.NormalizeHost(target);
        if (string.IsNullOrWhiteSpace(host)) return "Enter a hostname or IP.";
        var sb = new StringBuilder();
        try
        {
            if (IPAddress.TryParse(host, out var ip))
            {
                var entry = await Dns.GetHostEntryAsync(ip).ConfigureAwait(false);
                sb.AppendLine($"IP: {ip}");
                sb.AppendLine($"PTR: {entry.HostName}");
            }
            else
            {
                var entry = await Dns.GetHostEntryAsync(host, ct).ConfigureAwait(false);
                sb.AppendLine($"Host: {entry.HostName}");
                foreach (var a in entry.AddressList)
                    sb.AppendLine($"  {a.AddressFamily}: {a}");
            }
        }
        catch (Exception ex)
        {
            sb.AppendLine($"Lookup error: {ex.Message}");
        }
        return sb.ToString().TrimEnd();
    }

    public async Task<string> SendPacketTestAsync(string target, int port, bool udp, byte[] payload, int count, CancellationToken ct = default)
    {
        var host = PacketMatcher.NormalizeHost(target);
        var ip = await ResolveHostAsync(host, ct).ConfigureAwait(false);
        if (ip == null) return "Could not resolve host.";

        var sent = 0;
        var sw = Stopwatch.StartNew();
        try
        {
            if (udp)
            {
                using var client = new UdpClient(ip.AddressFamily);
                client.Connect(ip, port);
                for (int i = 0; i < count && !ct.IsCancellationRequested; i++)
                {
                    await client.SendAsync(payload, ct).ConfigureAwait(false);
                    sent++;
                }
            }
            else
            {
                using var client = new TcpClient(ip.AddressFamily);
                await client.ConnectAsync(ip, port, ct).ConfigureAwait(false);
                var stream = client.GetStream();
                for (int i = 0; i < count && !ct.IsCancellationRequested; i++)
                {
                    await stream.WriteAsync(payload, ct).ConfigureAwait(false);
                    sent++;
                }
            }
            sw.Stop();
            return $"Sent {sent} {(udp ? "UDP" : "TCP")} packet(s) ({payload.Length} bytes each) to {ip}:{port} in {sw.ElapsedMilliseconds} ms.";
        }
        catch (Exception ex)
        {
            return $"Error after {sent} packet(s): {ex.Message}";
        }
    }

    public virtual Task<IReadOnlyList<AdapterInfo>> GetAdapterDetailsAsync(CancellationToken ct = default)
    {
        var list = EnumerateNetworkInterfaces();
        return Task.FromResult<IReadOnlyList<AdapterInfo>>(list);
    }

    public static List<AdapterInfo> EnumerateNetworkInterfaces()
    {
        var list = new List<AdapterInfo>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                var props = ni.GetIPProperties();
                var v4 = props.UnicastAddresses.FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);
                var v6 = props.UnicastAddresses.FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetworkV6 && !u.Address.IsIPv6LinkLocal);
                var gw = props.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? "";
                var macBytes = ni.GetPhysicalAddress().GetAddressBytes();
                var mac = macBytes.Length == 6 ? string.Join(":", macBytes.Select(b => b.ToString("X2"))) : "";
                var speed = ni.Speed > 0 ? $"{ni.Speed / 1_000_000} Mbps" : "";

                list.Add(new AdapterInfo
                {
                    Id = ni.Id,
                    Name = ni.Name,
                    Description = ni.Description,
                    IpAddress = v4?.Address.ToString() ?? "",
                    Netmask = v4?.IPv4Mask?.ToString() ?? "",
                    Ipv6Address = v6?.Address.ToString() ?? "",
                    Gateway = gw,
                    MacAddress = mac,
                    Speed = speed,
                    Type = ni.NetworkInterfaceType.ToString(),
                    IsUp = ni.OperationalStatus == OperationalStatus.Up,
                    IsLoopback = ni.NetworkInterfaceType == NetworkInterfaceType.Loopback
                });
            }
        }
        catch { }
        return list.OrderByDescending(a => a.IsUp && !a.IsLoopback && !string.IsNullOrEmpty(a.IpAddress))
                   .ThenByDescending(a => a.IsUp)
                   .ThenBy(a => a.IsLoopback)
                   .ThenBy(a => a.Name)
                   .ToList();
    }

    protected static async Task<IPAddress?> ResolveHostAsync(string host, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out var parsed)) return parsed;
        try
        {
            var addrs = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
            return addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
        }
        catch
        {
            return await DohHttp.ResolveAsync(host, ct).ConfigureAwait(false);
        }
    }
}
