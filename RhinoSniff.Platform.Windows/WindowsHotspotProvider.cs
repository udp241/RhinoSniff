using System.Runtime.InteropServices;
using System.Text.Json;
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

        var winrt = await QueryWinRtStatusAsync(ct).ConfigureAwait(false);
        if (winrt != null)
            return winrt;

        var (code, stdout, _) = await ProcessRunner.RunAsync("netsh", "wlan show hostednetwork", ct).ConfigureAwait(false);
        if (code != 0)
            return new HotspotStatus { IsSupported = false, Message = "Mobile Hotspot unavailable on this adapter." };

        var running = stdout.Contains("Started", StringComparison.OrdinalIgnoreCase);
        var ssid = ExtractField(stdout, "SSID name")?.Trim('"', ' ') ?? "";
        var clientsText = ExtractField(stdout, "Number of clients")?.Trim();
        _ = int.TryParse(clientsText, out var clients);

        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = running,
            Ssid = ssid,
            ConnectedClients = clients,
            Message = running ? $"Hotspot active ({ssid})." : "Hotspot stopped."
        };
    }

    public async Task<HotspotStatus> ConfigureAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return new HotspotStatus { IsSupported = false, Message = "Windows only." };
        if (string.IsNullOrWhiteSpace(ssid))
            return new HotspotStatus { IsSupported = true, Message = "SSID cannot be empty." };
        if (password.Length < 8)
            return new HotspotStatus { IsSupported = true, Message = "Password must be at least 8 characters." };

        var winrt = await RunWinRtActionAsync("configure", ssid, password, ct).ConfigureAwait(false);
        if (winrt != null)
            return winrt;

        var (code, stdout, err) = await ProcessRunner.RunAsync("netsh", $"wlan set hostednetwork mode=allow ssid=\"{ssid}\" key=\"{password}\"", ct).ConfigureAwait(false);
        var status = await GetStatusAsync(ct).ConfigureAwait(false);
        return WithMessage(status, code == 0 ? $"Saved hotspot '{ssid}'." : (string.IsNullOrWhiteSpace(err) ? stdout.Trim() : err.Trim()));
    }

    public async Task<HotspotStatus> StartAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return new HotspotStatus { IsSupported = false, Message = "Windows only." };

        var hasCreds = !string.IsNullOrWhiteSpace(ssid) && password.Length >= 8;
        var winrt = await RunWinRtActionAsync("start", hasCreds ? ssid : null, hasCreds ? password : null, ct).ConfigureAwait(false);
        if (winrt != null)
            return winrt;

        if (hasCreds)
            await ProcessRunner.RunAsync("netsh", $"wlan set hostednetwork mode=allow ssid=\"{ssid}\" key=\"{password}\"", ct).ConfigureAwait(false);

        var (code, stdout, err) = await ProcessRunner.RunAsync("netsh", "wlan start hostednetwork", ct).ConfigureAwait(false);
        var status = await GetStatusAsync(ct).ConfigureAwait(false);
        return WithMessage(status, code == 0 ? "Hotspot started." : (string.IsNullOrWhiteSpace(err) ? stdout.Trim() : err.Trim()));
    }

    public async Task<HotspotStatus> StopAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return new HotspotStatus { IsSupported = false, Message = "Windows only." };

        var winrt = await RunWinRtActionAsync("stop", null, null, ct).ConfigureAwait(false);
        if (winrt != null)
            return winrt;

        var (_, stdout, err) = await ProcessRunner.RunAsync("netsh", "wlan stop hostednetwork", ct).ConfigureAwait(false);
        var status = await GetStatusAsync(ct).ConfigureAwait(false);
        return WithMessage(status, string.IsNullOrWhiteSpace(err) ? (string.IsNullOrWhiteSpace(stdout) ? "Hotspot stopped." : stdout.Trim()) : err.Trim());
    }

    private static async Task<HotspotStatus?> QueryWinRtStatusAsync(CancellationToken ct)
    {
        const string script =
            "$ErrorActionPreference='Stop';" +
            "Add-Type -AssemblyName System.Runtime.WindowsRuntime;" +
            "$null=[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime];" +
            "$null=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime];" +
            "$p=[Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile();" +
            "if(-not $p){@{supported=$false;message='No active internet connection profile for Mobile Hotspot.'}|ConvertTo-Json -Compress;exit 0};" +
            "$m=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($p);" +
            "$c=$m.GetCurrentAccessPointConfiguration();" +
            "$state=$m.TetheringOperationalState.ToString();" +
            "@{supported=$true;running=($state -eq 'On');ssid=$c.Ssid;pass=$c.Passphrase;clients=[int]$m.ClientCount;profile=$p.ProfileName;state=$state}|ConvertTo-Json -Compress";

        var (code, stdout, _) = await ProcessRunner.RunAsync("powershell", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"", ct).ConfigureAwait(false);
        if (code != 0 || string.IsNullOrWhiteSpace(stdout))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(stdout.Trim());
            var root = doc.RootElement;
            if (!root.TryGetProperty("supported", out var supEl) || !supEl.GetBoolean())
            {
                return new HotspotStatus
                {
                    IsSupported = false,
                    Message = root.TryGetProperty("message", out var m) ? m.GetString() ?? "" : "No internet connection profile."
                };
            }
            var running = root.TryGetProperty("running", out var r) && r.GetBoolean();
            var ssid = root.TryGetProperty("ssid", out var s) ? s.GetString() ?? "" : "";
            var pass = root.TryGetProperty("pass", out var ps) ? ps.GetString() ?? "" : "";
            var clients = root.TryGetProperty("clients", out var cl) ? cl.GetInt32() : 0;
            var profile = root.TryGetProperty("profile", out var pr) ? pr.GetString() ?? "" : "";
            return new HotspotStatus
            {
                IsSupported = true,
                IsRunning = running,
                Ssid = ssid,
                Passphrase = pass,
                ConnectedClients = clients,
                Message = running ? $"Hotspot active ({ssid}) via {profile}." : $"Hotspot stopped (uplink: {profile})."
            };
        }
        catch
        {
            return null;
        }
    }

    private static async Task<HotspotStatus?> RunWinRtActionAsync(string action, string? ssid, string? password, CancellationToken ct)
    {
        static string Esc(string s) => s.Replace("'", "''");
        const string waitHelper =
            "function Await($op,$type){" +
            "$asTask=[System.WindowsRuntimeSystemExtensions].GetMethods()|?{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation" + "`" + "1'}|Select -First 1;" +
            "$t=$asTask.MakeGenericMethod($type).Invoke($null,@($op));$t.Wait();return $t.Result};";

        var cfgBlock = "";
        if (!string.IsNullOrWhiteSpace(ssid) && !string.IsNullOrEmpty(password))
        {
            cfgBlock =
                "$c=$m.GetCurrentAccessPointConfiguration();" +
                $"$c.Ssid='{Esc(ssid)}';$c.Passphrase='{Esc(password)}';" +
                "$ca=$m.ConfigureAccessPointAsync($c);" +
                "$asAction=[System.WindowsRuntimeSystemExtensions].GetMethods()|?{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction'}|Select -First 1;" +
                "$asAction.Invoke($null,@($ca)).Wait();";
        }

        string body = action switch
        {
            "configure" => cfgBlock + "@{ok=$true;msg='Saved hotspot settings.'}|ConvertTo-Json -Compress",
            "start" => waitHelper + cfgBlock +
                "if($m.TetheringOperationalState -eq 'On'){@{ok=$true;msg='Hotspot already running.'}|ConvertTo-Json -Compress;exit 0};" +
                "$res=Await ($m.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult]);" +
                "@{ok=($res.Status.ToString() -eq 'Success');msg=('Start: ' + $res.Status.ToString() + ' ' + $res.AdditionalErrorMessage)}|ConvertTo-Json -Compress",
            "stop" => waitHelper +
                "if($m.TetheringOperationalState -eq 'Off'){@{ok=$true;msg='Hotspot stopped.'}|ConvertTo-Json -Compress;exit 0};" +
                "$res=Await ($m.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult]);" +
                "@{ok=($res.Status.ToString() -eq 'Success');msg=('Stop: ' + $res.Status.ToString() + ' ' + $res.AdditionalErrorMessage)}|ConvertTo-Json -Compress",
            _ => "@{ok=$false;msg='Unknown action.'}|ConvertTo-Json -Compress"
        };

        var script =
            "$ErrorActionPreference='Stop';" +
            "Add-Type -AssemblyName System.Runtime.WindowsRuntime;" +
            "$null=[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime];" +
            "$null=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime];" +
            "$p=[Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile();" +
            "if(-not $p){@{ok=$false;msg='No active internet connection profile.'}|ConvertTo-Json -Compress;exit 0};" +
            "$m=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($p);" +
            body;

        var (code, stdout, err) = await ProcessRunner.RunAsync("powershell", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"", ct).ConfigureAwait(false);
        if (code != 0)
            return null;

        var status = await QueryWinRtStatusAsync(ct).ConfigureAwait(false) ?? new HotspotStatus { IsSupported = true };
        try
        {
            using var doc = JsonDocument.Parse(stdout.Trim());
            if (doc.RootElement.TryGetProperty("msg", out var m))
                status = WithMessage(status, (m.GetString() ?? "").Trim());
        }
        catch
        {
            if (!string.IsNullOrWhiteSpace(err))
                status = WithMessage(status, err.Trim());
        }
        return status;
    }

    public Task<IReadOnlyList<SharedAdapterInfo>> ListAdaptersAsync(CancellationToken ct = default)
    {
        var result = new List<SharedAdapterInfo>();
        if (!OperatingSystem.IsWindows())
            return Task.FromResult<IReadOnlyList<SharedAdapterInfo>>(result);

        try
        {
            var t = Type.GetTypeFromProgID("HNetCfg.HNetShare");
            if (t == null) return Task.FromResult<IReadOnlyList<SharedAdapterInfo>>(result);
            var hnet = Activator.CreateInstance(t);
            if (hnet == null) return Task.FromResult<IReadOnlyList<SharedAdapterInfo>>(result);

            dynamic d = hnet;
            try
            {
                foreach (var conn in d.EnumEveryConnection)
                {
                    try
                    {
                        dynamic props = d.NetConnectionProps[conn];
                        dynamic cfg = d.INetSharingConfigurationForINetConnection[conn];
                        result.Add(new SharedAdapterInfo
                        {
                            Id = (string)(props.Guid ?? props.Name ?? ""),
                            Name = (string)(props.Name ?? ""),
                            Description = (string)(props.DeviceName ?? ""),
                            IsActive = (int)props.Status == 2,
                            SharingEnabled = (bool)cfg.SharingEnabled,
                            SharingRole = (int)cfg.SharingConnectionType
                        });
                    }
                    catch { }
                }
            }
            finally
            {
                if (Marshal.IsComObject(hnet)) Marshal.ReleaseComObject(hnet);
            }
        }
        catch { }

        return Task.FromResult<IReadOnlyList<SharedAdapterInfo>>(result);
    }

    public Task<(bool Ok, string Message)> EnableSharingAsync(string publicAdapterId, string privateAdapterId, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult((false, "Windows only."));
        if (string.IsNullOrWhiteSpace(publicAdapterId) || string.IsNullOrWhiteSpace(privateAdapterId))
            return Task.FromResult((false, "Pick both a public and a private adapter."));
        if (publicAdapterId == privateAdapterId)
            return Task.FromResult((false, "Public and private adapter must be different."));

        return Task.Run<(bool, string)>(() =>
        {
            if (!OperatingSystem.IsWindows()) return (false, "Windows only.");
            try
            {
                var t = Type.GetTypeFromProgID("HNetCfg.HNetShare");
                if (t == null) return (false, "HNetCfg.HNetShare COM class not found.");
                var hnet = Activator.CreateInstance(t);
                if (hnet == null) return (false, "Failed to initialize HNetCfg.HNetShare.");

                dynamic d = hnet;
                try
                {
                    foreach (var conn in d.EnumEveryConnection)
                    {
                        try
                        {
                            dynamic cfg = d.INetSharingConfigurationForINetConnection[conn];
                            if ((bool)cfg.SharingEnabled) cfg.DisableSharing();
                        }
                        catch { }
                    }

                    bool appliedPublic = false, appliedPrivate = false;
                    foreach (var conn in d.EnumEveryConnection)
                    {
                        try
                        {
                            dynamic props = d.NetConnectionProps[conn];
                            var id = (string)(props.Guid ?? props.Name ?? "");
                            dynamic cfg = d.INetSharingConfigurationForINetConnection[conn];
                            if (id == publicAdapterId)
                            {
                                cfg.EnableSharing(IcsPublic);
                                appliedPublic = true;
                            }
                            else if (id == privateAdapterId)
                            {
                                cfg.EnableSharing(IcsPrivate);
                                appliedPrivate = true;
                            }
                        }
                        catch { }
                    }

                    if (!appliedPublic) return (false, "Public adapter not found.");
                    if (!appliedPrivate) return (false, "Private adapter not found.");
                    return (true, "Internet sharing enabled.");
                }
                finally
                {
                    if (Marshal.IsComObject(hnet)) Marshal.ReleaseComObject(hnet);
                }
            }
            catch (Exception ex)
            {
                return (false, $"ICS error (run as Admin): {ex.Message}");
            }
        }, ct);
    }

    public Task<(bool Ok, string Message)> DisableSharingAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult((false, "Windows only."));

        return Task.Run<(bool, string)>(() =>
        {
            if (!OperatingSystem.IsWindows()) return (false, "Windows only.");
            try
            {
                var t = Type.GetTypeFromProgID("HNetCfg.HNetShare");
                if (t == null) return (false, "HNetCfg.HNetShare COM class not found.");
                var hnet = Activator.CreateInstance(t);
                if (hnet == null) return (false, "Failed to initialize HNetCfg.HNetShare.");

                dynamic d = hnet;
                try
                {
                    int disabled = 0;
                    foreach (var conn in d.EnumEveryConnection)
                    {
                        try
                        {
                            dynamic cfg = d.INetSharingConfigurationForINetConnection[conn];
                            if ((bool)cfg.SharingEnabled)
                            {
                                cfg.DisableSharing();
                                disabled++;
                            }
                        }
                        catch { }
                    }
                    return (true, disabled > 0 ? $"Disabled sharing on {disabled} adapter(s)." : "No active ICS rules.");
                }
                finally
                {
                    if (Marshal.IsComObject(hnet)) Marshal.ReleaseComObject(hnet);
                }
            }
            catch (Exception ex)
            {
                return (false, $"ICS error (run as Admin): {ex.Message}");
            }
        }, ct);
    }

    
    private static HotspotStatus WithMessage(HotspotStatus s, string message) => new()
    {
        IsSupported = s.IsSupported,
        IsRunning = s.IsRunning,
        Ssid = s.Ssid,
        Passphrase = s.Passphrase,
        InterfaceName = s.InterfaceName,
        ConnectedClients = s.ConnectedClients,
        Message = message
    };

    private static string? ExtractField(string stdout, string key)
    {
        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith(key, StringComparison.OrdinalIgnoreCase))
            {
                var idx = line.IndexOf(':');
                if (idx >= 0) return line[(idx + 1)..].Trim();
            }
        }
        return null;
    }
}
