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
            return new HotspotStatus { IsSupported = false, Message = "nmcli not available. Install NetworkManager to manage Wi-Fi hotspots." };

        var activeName = "";
        var activeIface = "";
        var active = false;

        var (code, stdout, _) = await ProcessRunner.RunAsync("nmcli", "-t -f NAME,TYPE,DEVICE connection show --active", ct).ConfigureAwait(false);
        if (code == 0)
        {
            foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var p = line.Split(':');
                var name = p.ElementAtOrDefault(0) ?? "";
                var dev = p.ElementAtOrDefault(2) ?? "";
                if (name.Contains("Hotspot", StringComparison.OrdinalIgnoreCase) || name.Contains("wifi-ap", StringComparison.OrdinalIgnoreCase))
                {
                    active = true;
                    activeName = name;
                    activeIface = dev;
                    break;
                }
            }
        }

        var ssid = "";
        var psk = "";
        var lookupName = active ? activeName : "Hotspot";
        var (sc, sOut, _) = await ProcessRunner.RunAsync("nmcli", $"-s -g 802-11-wireless.ssid,802-11-wireless-security.psk connection show \"{Escape(lookupName)}\"", ct).ConfigureAwait(false);
        if (sc == 0 && !string.IsNullOrWhiteSpace(sOut))
        {
            var lines = sOut.Split('\n');
            ssid = lines.ElementAtOrDefault(0)?.Trim() ?? "";
            psk = lines.ElementAtOrDefault(1)?.Trim() ?? "";
        }

        var (_, devs, _) = await ProcessRunner.RunAsync("nmcli", "-t -f DEVICE,TYPE,STATE device", ct).ConfigureAwait(false);
        var wifi = devs.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault(l => l.Contains(":wifi:"));
        if (string.IsNullOrEmpty(activeIface))
            activeIface = wifi?.Split(':').FirstOrDefault() ?? "";

        var clients = 0;
        if (active && !string.IsNullOrEmpty(activeIface))
        {
            var (ic, iOut, _) = await ProcessRunner.RunAsync("iw", $"dev {activeIface} station dump", ct).ConfigureAwait(false);
            if (ic == 0)
                clients = iOut.Split('\n').Count(l => l.StartsWith("Station ", StringComparison.OrdinalIgnoreCase));
        }

        if (wifi == null && !active)
        {
            return new HotspotStatus
            {
                IsSupported = false,
                IsRunning = false,
                Ssid = ssid,
                Passphrase = psk,
                InterfaceName = activeIface,
                ConnectedClients = 0,
                Message = "No Wi-Fi adapter detected on this machine. Use Ethernet Sharing (ICS) or attach a USB Wi-Fi adapter."
            };
        }

        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = active,
            Ssid = ssid,
            Passphrase = psk,
            InterfaceName = activeIface,
            ConnectedClients = clients,
            Message = active ? $"Active on {activeIface} ({clients} client{(clients == 1 ? "" : "s")})" : "Ready"
        };
    }

    public async Task<HotspotStatus> ConfigureAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default)
    {
        if (!IsSupported)
            return new HotspotStatus { IsSupported = false, Message = "nmcli not available." };
        if (string.IsNullOrWhiteSpace(ssid))
            return new HotspotStatus { IsSupported = true, Message = "SSID cannot be empty." };
        if (password.Length < 8)
            return new HotspotStatus { IsSupported = true, Message = "Passphrase must be at least 8 characters (WPA2 minimum)." };

        var (ec, _, _) = await ProcessRunner.RunAsync("nmcli", "connection show Hotspot", ct).ConfigureAwait(false);
        if (ec == 0)
        {
            var (mc, mOut, mErr) = await ProcessRunner.RunAsync(
                "nmcli",
                $"connection modify Hotspot 802-11-wireless.ssid \"{Escape(ssid)}\" 802-11-wireless-security.key-mgmt wpa-psk 802-11-wireless-security.psk \"{Escape(password)}\"",
                ct).ConfigureAwait(false);
            return new HotspotStatus
            {
                IsSupported = true,
                Ssid = ssid,
                Passphrase = password,
                InterfaceName = interfaceName ?? "",
                Message = mc == 0 ? "Hotspot config saved." : FirstError(mErr, mOut)
            };
        }

        var ifArg = string.IsNullOrWhiteSpace(interfaceName) ? "" : $"ifname \"{Escape(interfaceName)}\" ";
        var (ac, aOut, aErr) = await ProcessRunner.RunAsync(
            "nmcli",
            $"connection add type wifi {ifArg}con-name Hotspot autoconnect no ssid \"{Escape(ssid)}\" 802-11-wireless.mode ap 802-11-wireless.band bg ipv4.method shared 802-11-wireless-security.key-mgmt wpa-psk 802-11-wireless-security.psk \"{Escape(password)}\"",
            ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = true,
            Ssid = ssid,
            Passphrase = password,
            InterfaceName = interfaceName ?? "",
            Message = ac == 0 ? "Hotspot profile created." : FirstError(aErr, aOut)
        };
    }

    public async Task<HotspotStatus> StartAsync(string ssid, string password, string? interfaceName, CancellationToken ct = default)
    {
        if (!IsSupported)
            return new HotspotStatus { IsSupported = false, Message = "nmcli not available." };
        if (string.IsNullOrWhiteSpace(ssid))
            return new HotspotStatus { IsSupported = true, Message = "SSID cannot be empty." };
        if (password.Length < 8)
            return new HotspotStatus { IsSupported = true, Message = "Passphrase must be at least 8 characters (WPA2 minimum)." };

        var ifArg = string.IsNullOrWhiteSpace(interfaceName) ? "" : $"ifname {interfaceName} ";
        var (code, stdout, err) = await ProcessRunner.RunAsync("nmcli", $"device wifi hotspot {ifArg}ssid \"{Escape(ssid)}\" password \"{Escape(password)}\"", ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = true,
            IsRunning = code == 0,
            Ssid = ssid,
            Passphrase = password,
            InterfaceName = interfaceName ?? "",
            Message = code == 0 ? (stdout.Trim().Length > 0 ? stdout.Trim() : "Hotspot started.") : FirstError(err, stdout)
        };
    }

    public async Task<HotspotStatus> StopAsync(CancellationToken ct = default)
    {
        var (_, stdout, err) = await ProcessRunner.RunAsync("nmcli", "connection down Hotspot", ct).ConfigureAwait(false);
        return new HotspotStatus
        {
            IsSupported = IsSupported,
            IsRunning = false,
            Message = string.IsNullOrWhiteSpace(err) ? (string.IsNullOrWhiteSpace(stdout) ? "Hotspot stopped." : stdout.Trim()) : err.Trim()
        };
    }

    public async Task<IReadOnlyList<SharedAdapterInfo>> ListAdaptersAsync(CancellationToken ct = default)
    {
        var nics = CommonToolsProvider.EnumerateNetworkInterfaces();
        var sharedDevs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var defaultDev = "";

        if (IsSupported)
        {
            var (rc, routeOut, _) = await ProcessRunner.RunAsync("ip", "route show default", ct).ConfigureAwait(false);
            if (rc == 0)
            {
                var parts = routeOut.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                var idx = Array.IndexOf(parts, "dev");
                if (idx >= 0 && idx + 1 < parts.Length)
                    defaultDev = parts[idx + 1].Trim();
            }

            var (cc, activeOut, _) = await ProcessRunner.RunAsync("nmcli", "-t -f NAME,DEVICE connection show --active", ct).ConfigureAwait(false);
            if (cc == 0)
            {
                foreach (var line in activeOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var p = line.Split(':');
                    var name = p.ElementAtOrDefault(0) ?? "";
                    var dev = p.ElementAtOrDefault(1) ?? "";
                    if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(dev)) continue;
                    var (mc, mOut, _) = await ProcessRunner.RunAsync("nmcli", $"-g ipv4.method connection show \"{Escape(name)}\"", ct).ConfigureAwait(false);
                    if (mc == 0 && mOut.Trim().Equals("shared", StringComparison.OrdinalIgnoreCase))
                        sharedDevs.Add(dev);
                }
            }
        }

        var result = new List<SharedAdapterInfo>();
        foreach (var a in nics.Where(x => !x.IsLoopback))
        {
            int? role = null;
            var enabled = false;
            if (sharedDevs.Contains(a.Name))
            {
                enabled = true;
                role = 1;
            }
            else if (sharedDevs.Count > 0 && a.Name.Equals(defaultDev, StringComparison.OrdinalIgnoreCase))
            {
                enabled = true;
                role = 0;
            }

            result.Add(new SharedAdapterInfo
            {
                Name = a.Name,
                Description = string.IsNullOrWhiteSpace(a.Description) ? a.Type : a.Description,
                Id = a.Name,
                SharingEnabled = enabled,
                SharingRole = role,
                IsActive = a.IsUp
            });
        }
        return result;
    }

    public async Task<(bool Ok, string Message)> EnableSharingAsync(string publicAdapterId, string privateAdapterId, CancellationToken ct = default)
    {
        if (!IsSupported)
            return (false, "nmcli not available.");
        if (string.IsNullOrWhiteSpace(publicAdapterId) || string.IsNullOrWhiteSpace(privateAdapterId))
            return (false, "Pick both a public and a private adapter.");
        if (string.Equals(publicAdapterId, privateAdapterId, StringComparison.OrdinalIgnoreCase))
            return (false, "Public and private adapter must be different.");

        var (cc, activeOut, _) = await ProcessRunner.RunAsync("nmcli", "-t -f NAME,DEVICE connection show --active", ct).ConfigureAwait(false);
        string? conName = null;
        if (cc == 0)
        {
            foreach (var line in activeOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var p = line.Split(':');
                if (p.Length >= 2 && p[1].Equals(privateAdapterId, StringComparison.OrdinalIgnoreCase))
                {
                    conName = p[0];
                    break;
                }
            }
        }

        if (string.IsNullOrEmpty(conName))
        {
            conName = $"RhinoSniff-Share-{privateAdapterId}";
            var (ac, aOut, aErr) = await ProcessRunner.RunAsync(
                "nmcli",
                $"connection add type ethernet ifname \"{Escape(privateAdapterId)}\" con-name \"{Escape(conName)}\" ipv4.method shared",
                ct).ConfigureAwait(false);
            if (ac != 0)
                return (false, FirstError(aErr, aOut));
        }
        else
        {
            var (mc, mOut, mErr) = await ProcessRunner.RunAsync(
                "nmcli",
                $"connection modify \"{Escape(conName)}\" ipv4.method shared",
                ct).ConfigureAwait(false);
            if (mc != 0)
                return (false, FirstError(mErr, mOut));
        }

        var (uc, uOut, uErr) = await ProcessRunner.RunAsync("nmcli", $"connection up \"{Escape(conName)}\"", ct).ConfigureAwait(false);
        if (uc != 0)
            return (false, FirstError(uErr, uOut));

        return (true, $"Internet sharing enabled ({publicAdapterId} -> {privateAdapterId}).");
    }

    public async Task<(bool Ok, string Message)> DisableSharingAsync(CancellationToken ct = default)
    {
        if (!IsSupported)
            return (false, "nmcli not available.");

        var (cc, outText, _) = await ProcessRunner.RunAsync("nmcli", "-t -f NAME connection show", ct).ConfigureAwait(false);
        var disabled = 0;
        if (cc == 0)
        {
            foreach (var name in outText.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var (mc, mOut, _) = await ProcessRunner.RunAsync("nmcli", $"-g ipv4.method connection show \"{Escape(name)}\"", ct).ConfigureAwait(false);
                if (mc == 0 && mOut.Trim().Equals("shared", StringComparison.OrdinalIgnoreCase))
                {
                    if (name.StartsWith("RhinoSniff-Share-", StringComparison.OrdinalIgnoreCase))
                        await ProcessRunner.RunAsync("nmcli", $"connection delete \"{Escape(name)}\"", ct).ConfigureAwait(false);
                    else
                        await ProcessRunner.RunAsync("nmcli", $"connection modify \"{Escape(name)}\" ipv4.method auto", ct).ConfigureAwait(false);
                    disabled++;
                }
            }
        }
        return (true, disabled > 0 ? $"Disabled sharing on {disabled} connection(s)." : "No shared connections active.");
    }

    private static string Escape(string s) => s.Replace("\"", "\\\"");

    private static string FirstError(string err, string stdout)
    {
        var txt = string.IsNullOrWhiteSpace(err) ? stdout : err;
        return string.IsNullOrWhiteSpace(txt) ? "Operation failed." : txt.Trim();
    }
}
