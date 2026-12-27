using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Platform.Windows;

public sealed class WindowsHotspotProvider : IHotspotProvider
{
    public bool IsSupported => OperatingSystem.IsWindows();

    public async Task<HotspotStatus> GetStatusAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return new HotspotStatus { IsSupported = false, Message = "Windows only." };

        var (code, stdout, _) = await ProcessRunner.RunAsync("netsh", "wlan show hostednetwork", ct).ConfigureAwait(false);
        var running = code == 0 && stdout.Contains("Status", StringComparison.OrdinalIgnoreCase) && stdout.Contains("Started", StringComparison.OrdinalIgnoreCase);
        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = running,
            Message = running ? "Active" : "Ready"
        };
    }

    public async Task<HotspotStatus> StartAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default)
    {
        await ProcessRunner.RunAsync("netsh", $"wlan set hostednetwork mode=allow ssid=\"{ssid}\" key=\"{password}\"", ct).ConfigureAwait(false);
        var (code, stdout, err) = await ProcessRunner.RunAsync("netsh", "wlan start hostednetwork", ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = code == 0,
            Ssid = ssid,
            Message = code == 0 ? stdout.Trim() : (string.IsNullOrWhiteSpace(err) ? stdout.Trim() : err.Trim())
        };
    }

    public async Task<HotspotStatus> StopAsync(CancellationToken ct = default)
    {
        var (_, stdout, err) = await ProcessRunner.RunAsync("netsh", "wlan stop hostednetwork", ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = false,
            Message = string.IsNullOrWhiteSpace(err) ? stdout.Trim() : err.Trim()
        };
    }
}
