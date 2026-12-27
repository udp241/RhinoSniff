using System.Diagnostics;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Platform.Linux;

public sealed class LinuxPacketCaptureProvider : IPacketCaptureProvider
{
    private Process? _dumpcap;
    private CancellationTokenSource? _cts;
    private Task? _readTask;

    public bool IsCapturing { get; private set; }
    public AdapterInfo? ActiveAdapter { get; private set; }

    public event Action<PacketSample>? PacketReceived;
    public event Action<string>? StatusChanged;

    public IReadOnlyList<AdapterInfo> ListAdapters()
    {
        var list = CommonToolsProvider.EnumerateNetworkInterfaces();
        if (Directory.Exists("/sys/class/net"))
        {
            foreach (var dir in Directory.GetDirectories("/sys/class/net"))
            {
                var name = Path.GetFileName(dir);
                if (!list.Any(a => a.Name == name))
                {
                    list.Add(new AdapterInfo
                    {
                        Id = name,
                        Name = name,
                        Description = name,
                        IsLoopback = name == "lo"
                    });
                }
            }
        }
        return list.OrderByDescending(a => a.IsUp && !a.IsLoopback && !string.IsNullOrEmpty(a.IpAddress))
                   .ThenByDescending(a => a.Name == "eth0")
                   .ThenByDescending(a => a.IsUp)
                   .ThenBy(a => a.IsLoopback)
                   .ThenBy(a => a.Name)
                   .ToList();
    }

    public Task StartCaptureAsync(AdapterInfo adapter, CancellationToken ct = default)
    {
        StopCapture();

        var dumpcapPath = File.Exists("/usr/bin/dumpcap") ? "/usr/bin/dumpcap" : "dumpcap";
        var localIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(adapter.IpAddress)) localIps.Add(adapter.IpAddress);
        if (!string.IsNullOrWhiteSpace(adapter.Ipv6Address)) localIps.Add(adapter.Ipv6Address);
        foreach (var a in ListAdapters())
        {
            if (!string.IsNullOrWhiteSpace(a.IpAddress)) localIps.Add(a.IpAddress);
        }

        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var psi = new ProcessStartInfo
        {
            FileName = dumpcapPath,
            Arguments = $"-i {adapter.Name} -P -q -w -",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        try
        {
            _dumpcap = Process.Start(psi) ?? throw new InvalidOperationException("Could not launch dumpcap.");
        }
        catch (Exception ex)
        {
            StatusChanged?.Invoke($"Capture error: {ex.Message}");
            throw;
        }

        ActiveAdapter = adapter;
        IsCapturing = true;
        StatusChanged?.Invoke($"Capturing on {adapter.Name}");

        var token = _cts.Token;
        var proc = _dumpcap;
        _readTask = Task.Run(async () =>
        {
            try
            {
                await PcapReader.ReadStreamAsync(proc.StandardOutput.BaseStream, localIps, pkt => PacketReceived?.Invoke(pkt), token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                if (!token.IsCancellationRequested)
                    StatusChanged?.Invoke($"Capture stopped: {ex.Message}");
            }
            finally
            {
                if (ReferenceEquals(_dumpcap, proc))
                {
                    IsCapturing = false;
                    try
                    {
                        var err = await proc.StandardError.ReadToEndAsync().ConfigureAwait(false);
                        if (!string.IsNullOrWhiteSpace(err) && !token.IsCancellationRequested)
                            StatusChanged?.Invoke(err.Trim().Split('\n')[0]);
                    }
                    catch { }
                }
            }
        }, token);

        return Task.CompletedTask;
    }

    public void StopCapture()
    {
        var proc = _dumpcap;
        _dumpcap = null;
        try { _cts?.Cancel(); } catch { }
        if (proc != null)
        {
            try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
            try { proc.Dispose(); } catch { }
        }
        _cts?.Dispose();
        _cts = null;
        IsCapturing = false;
        StatusChanged?.Invoke("Stopped");
    }

    public async Task<int> OpenPcapAsync(string filePath, Action<PacketSample> onPacket, CancellationToken ct = default)
    {
        var localIps = new HashSet<string>(ListAdapters().Where(a => !string.IsNullOrEmpty(a.IpAddress)).Select(a => a.IpAddress), StringComparer.OrdinalIgnoreCase);
        await using var fs = File.OpenRead(filePath);
        return await PcapReader.ReadStreamAsync(fs, localIps, onPacket, ct).ConfigureAwait(false);
    }

    public void Dispose() => StopCapture();
}
