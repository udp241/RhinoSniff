using System.Runtime.InteropServices;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Platform.Windows;

public sealed class WindowsHotspotProvider : IHotspotProvider
{
    private const int IcsPublic = 0;
    private const int IcsPrivate = 1;

    public bool IsSupported => OperatingSystem.IsWindows();

    public async Task<HotspotStatus> GetStatusAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return new HotspotStatus { IsSupported = false, Message = "Windows only." };

        var (code, stdout, _) = await ProcessRunner.RunAsync("netsh", "wlan show hostednetwork", ct).ConfigureAwait(false);
        var running = code == 0 && stdout.Contains("Status", StringComparison.OrdinalIgnoreCase) && stdout.Contains("Started", StringComparison.OrdinalIgnoreCase);
        var ssid = ExtractField(stdout, "SSID name")?.Trim('"') ?? "";
        var clientsStr = ExtractField(stdout, "Number of clients");
        int.TryParse(clientsStr, out var clients);
        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = running,
            Ssid = ssid,
            ConnectedClients = clients,
            Message = running ? $"Active ({clients} client{(clients == 1 ? "" : "s")})" : "Ready"
        };
    }

    public async Task<HotspotStatus> ConfigureAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return new HotspotStatus { IsSupported = false, Message = "Windows only." };
        if (string.IsNullOrWhiteSpace(ssid))
            return new HotspotStatus { IsSupported = true, Message = "SSID cannot be empty." };
        if (password.Length < 8)
            return new HotspotStatus { IsSupported = true, Message = "Passphrase must be at least 8 characters (WPA2 minimum)." };

        var (code, stdout, err) = await ProcessRunner.RunAsync("netsh", $"wlan set hostednetwork mode=allow ssid=\"{ssid}\" key=\"{password}\"", ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = true,
            Ssid = ssid,
            Passphrase = password,
            Message = code == 0 ? "Hotspot config saved." : (string.IsNullOrWhiteSpace(err) ? stdout.Trim() : err.Trim())
        };
    }

    public async Task<HotspotStatus> StartAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return new HotspotStatus { IsSupported = false, Message = "Windows only." };
        await ProcessRunner.RunAsync("netsh", $"wlan set hostednetwork mode=allow ssid=\"{ssid}\" key=\"{password}\"", ct).ConfigureAwait(false);
        var (code, stdout, err) = await ProcessRunner.RunAsync("netsh", "wlan start hostednetwork", ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = code == 0,
            Ssid = ssid,
            Passphrase = password,
            Message = code == 0 ? stdout.Trim() : (string.IsNullOrWhiteSpace(err) ? stdout.Trim() : err.Trim())
        };
    }

    public async Task<HotspotStatus> StopAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return new HotspotStatus { IsSupported = false, Message = "Windows only." };
        var (_, stdout, err) = await ProcessRunner.RunAsync("netsh", "wlan stop hostednetwork", ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = false,
            Message = string.IsNullOrWhiteSpace(err) ? stdout.Trim() : err.Trim()
        };
    }

    public Task<IReadOnlyList<SharedAdapterInfo>> ListAdaptersAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult<IReadOnlyList<SharedAdapterInfo>>(Array.Empty<SharedAdapterInfo>());

        return Task.Run<IReadOnlyList<SharedAdapterInfo>>(() =>
        {
            var list = new List<SharedAdapterInfo>();
            object? hnet = null;
            try
            {
                if (!OperatingSystem.IsWindows()) return list;
                var t = Type.GetTypeFromProgID("HNetCfg.HNetShare");
                if (t == null) return list;
                hnet = Activator.CreateInstance(t);
                if (hnet == null) return list;
                dynamic d = hnet;
                foreach (dynamic conn in d.EnumEveryConnection)
                {
                    try
                    {
                        dynamic props = d.NetConnectionProps[conn];
                        var name = (string)props.Name;
                        var guid = (string)props.Guid;
                        var device = (string)props.DeviceName;
                        var status = (int)props.Status;

                        dynamic cfg = d.INetSharingConfigurationForINetConnection[conn];
                        bool enabled = (bool)cfg.SharingEnabled;
                        int? role = null;
                        if (enabled)
                        {
                            try { role = (int)cfg.SharingConnectionType; } catch { }
                        }

                        list.Add(new SharedAdapterInfo
                        {
                            Name = name ?? "",
                            Description = device ?? "",
                            Id = guid ?? "",
                            SharingEnabled = enabled,
                            SharingRole = role,
                            IsActive = status == 2
                        });
                    }
                    catch { }
                }
            }
            catch { }
            finally
            {
                if (hnet != null && OperatingSystem.IsWindows())
                    Marshal.ReleaseComObject(hnet);
            }
            return list;
        }, ct);
    }

    public Task<(bool Ok, string Message)> EnableSharingAsync(string publicAdapterId, string privateAdapterId, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult((false, "Windows only."));
        if (string.IsNullOrWhiteSpace(publicAdapterId) || string.IsNullOrWhiteSpace(privateAdapterId))
            return Task.FromResult((false, "Pick both a public and a private adapter."));
        if (string.Equals(publicAdapterId, privateAdapterId, StringComparison.OrdinalIgnoreCase))
            return Task.FromResult((false, "Public and private adapter must be different."));

        return Task.Run<(bool, string)>(() =>
        {
            object? hnet = null;
            try
            {
                if (!OperatingSystem.IsWindows()) return (false, "Windows only.");
                var t = Type.GetTypeFromProgID("HNetCfg.HNetShare");
                if (t == null) return (false, "HNetCfg.HNetShare COM class not found.");
                hnet = Activator.CreateInstance(t);
                if (hnet == null) return (false, "Failed to initialize HNetCfg.HNetShare.");
                dynamic d = hnet;

                foreach (dynamic conn in d.EnumEveryConnection)
                {
                    try
                    {
                        dynamic cfg = d.INetSharingConfigurationForINetConnection[conn];
                        if ((bool)cfg.SharingEnabled) cfg.DisableSharing();
                    }
                    catch { }
                }

                bool appliedPublic = false, appliedPrivate = false;
                foreach (dynamic conn in d.EnumEveryConnection)
                {
                    dynamic props = d.NetConnectionProps[conn];
                    var guid = (string)props.Guid;
                    dynamic cfg = d.INetSharingConfigurationForINetConnection[conn];
                    if (string.Equals(guid, publicAdapterId, StringComparison.OrdinalIgnoreCase))
                    {
                        cfg.EnableSharing(IcsPublic);
                        appliedPublic = true;
                    }
                    else if (string.Equals(guid, privateAdapterId, StringComparison.OrdinalIgnoreCase))
                    {
                        cfg.EnableSharing(IcsPrivate);
                        appliedPrivate = true;
                    }
                }

                if (!appliedPublic) return (false, "Public adapter not found.");
                if (!appliedPrivate) return (false, "Private adapter not found.");
                return (true, "Internet sharing enabled.");
            }
            catch (Exception ex)
            {
                return (false, ex.Message);
            }
            finally
            {
                if (hnet != null && OperatingSystem.IsWindows())
                    Marshal.ReleaseComObject(hnet);
            }
        }, ct);
    }

    public Task<(bool Ok, string Message)> DisableSharingAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult((false, "Windows only."));

        return Task.Run<(bool, string)>(() =>
        {
            object? hnet = null;
            try
            {
                if (!OperatingSystem.IsWindows()) return (false, "Windows only.");
                var t = Type.GetTypeFromProgID("HNetCfg.HNetShare");
                if (t == null) return (false, "HNetCfg.HNetShare COM class not found.");
                hnet = Activator.CreateInstance(t);
                if (hnet == null) return (false, "Failed to initialize HNetCfg.HNetShare.");
                dynamic d = hnet;
                foreach (dynamic conn in d.EnumEveryConnection)
                {
                    try
                    {
                        dynamic cfg = d.INetSharingConfigurationForINetConnection[conn];
                        if ((bool)cfg.SharingEnabled) cfg.DisableSharing();
                    }
                    catch { }
                }
                return (true, "Internet sharing disabled.");
            }
            catch (Exception ex)
            {
                return (false, ex.Message);
            }
            finally
            {
                if (hnet != null && OperatingSystem.IsWindows())
                    Marshal.ReleaseComObject(hnet);
            }
        }, ct);
    }

    private static string? ExtractField(string stdout, string key)
    {
        foreach (var line in stdout.Split('\n'))
        {
            var idx = line.IndexOf(key, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                var colon = line.IndexOf(':', idx);
                if (colon >= 0) return line[(colon + 1)..].Trim();
            }
        }
        return null;
    }
}
