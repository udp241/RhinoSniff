using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Platform.Linux;

public sealed class LinuxHotspotProvider : IHotspotProvider
{
    public bool IsSupported => File.Exists("/usr/bin/nmcli");

    public async Task<HotspotStatus> GetStatusAsync(CancellationToken ct = default)
    {
        if (!IsSupported)
            return new HotspotStatus { IsSupported = false, Message = "nmcli not available." };

        var (code, stdout, _) = await ProcessRunner.RunAsync("nmcli", "-t -f NAME,TYPE,DEVICE connection show --active", ct).ConfigureAwait(false);
        if (code == 0)
        {
            foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                if (line.Contains("Hotspot", StringComparison.OrdinalIgnoreCase) || line.Contains("wifi-ap", StringComparison.OrdinalIgnoreCase))
                {
                    var p = line.Split(':');
                    return new HotspotStatus
                    {
                        IsSupported = true,
                        IsRunning = true,
                        Ssid = p.ElementAtOrDefault(0) ?? "",
                        InterfaceName = p.ElementAtOrDefault(2) ?? "",
                        Message = "Active"
                    };
                }
            }
        }

        var (_, devs, _) = await ProcessRunner.RunAsync("nmcli", "-t -f DEVICE,TYPE,STATE device", ct).ConfigureAwait(false);
        var wifi = devs.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault(l => l.Contains(":wifi:"));
        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = false,
            InterfaceName = wifi?.Split(':').FirstOrDefault() ?? "",
            Message = wifi != null ? "Ready" : "No Wi-Fi adapter detected on this machine."
        };
    }

    public async Task<HotspotStatus> StartAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default)
    {
        if (!IsSupported)
            return new HotspotStatus { IsSupported = false, Message = "nmcli not available." };
        var ifArg = string.IsNullOrWhiteSpace(interfaceName) ? "" : $"ifname {interfaceName} ";
        var (code, stdout, err) = await ProcessRunner.RunAsync("nmcli", $"device wifi hotspot {ifArg}ssid \"{ssid}\" password \"{password}\"", ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = code == 0,
            Ssid = ssid,
            InterfaceName = interfaceName ?? "",
            Message = code == 0 ? (stdout.Trim().Length > 0 ? stdout.Trim() : "Hotspot started.") : err.Trim()
        };
    }

    public async Task<HotspotStatus> StopAsync(CancellationToken ct = default)
    {
        var (_, stdout, err) = await ProcessRunner.RunAsync("nmcli", "connection down Hotspot", ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = IsSupported,
            IsRunning = false,
            Message = string.IsNullOrWhiteSpace(err) ? (string.IsNullOrWhiteSpace(stdout) ? "Stopped." : stdout.Trim()) : err.Trim()
        };
    }
}
