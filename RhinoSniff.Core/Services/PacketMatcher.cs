using System.Globalization;
using System.Net;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Core.Services;

public static class PacketMatcher
{
    public static string NormalizeHost(string? input)
    {
        var t = (input ?? "").Trim();
        var scheme = t.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0) t = t[(scheme + 3)..];
        if (t.StartsWith('['))
        {
            var close = t.IndexOf(']');
            return close < 0 ? t[1..] : t[1..close];
        }
        var cut = t.IndexOfAny(new[] { '/', '?', '#' });
        if (cut >= 0) t = t[..cut];
        var at = t.LastIndexOf('@');
        if (at >= 0) t = t[(at + 1)..];
        var colon = t.IndexOf(':');
        if (colon >= 0 && t.IndexOf(':', colon + 1) < 0) t = t[..colon];
        return t.TrimEnd('.');
    }

    public static string DetectPacketType(PacketSample pkt, string? matchedLabel = null)
    {
        if (!string.IsNullOrWhiteSpace(matchedLabel)) return matchedLabel;
        var p = pkt.IsOutbound ? pkt.DestPort : pkt.SourcePort;
        if (p == 0) p = pkt.DestPort;
        if (pkt.Protocol == "UDP")
        {
            return p switch
            {
                53 => "DNS",
                67 or 68 => "DHCP",
                123 => "NTP",
                443 => "QUIC",
                500 or 4500 => "IPsec",
                1900 => "SSDP",
                3074 => "Xbox/Game",
                3478 or 3479 or 3480 => pkt.PayloadLength == 64 ? "PSN/STUN" : "STUN",
                5060 or 5061 => "SIP",
                5353 => "mDNS",
                6672 => "GTA Online",
                >= 9000 and <= 9100 => "Fortnite",
19132 or 19133 => "MC Bedrock",
                >= 19000 and <= 19999 => "Voice/RTC",
                >= 27000 and <= 27036 => "Valve/Steam",
                _ => pkt.PayloadLength == 56 ? "Xbox Party?" : pkt.PayloadLength == 64 ? "PSN Party?" : "UDP"
            };
        }
        return p switch
        {
            21 => "FTP",
            22 => "SSH",
            23 => "Telnet",
            25 or 587 => "SMTP",
            53 => "DNS",
            80 or 8080 => "HTTP",
            110 => "POP3",
            143 => "IMAP",
            443 or 8443 => "HTTPS/TLS",
            445 => "SMB",
            3306 => "MySQL",
            3389 => "RDP",
            5432 => "Postgres",
            5900 => "VNC",
            6379 => "Redis",
            25565 => "Minecraft",
            _ => "TCP"
        };
    }

    public static bool MatchesPreset(FilterPreset preset, string protocol, ushort destPort, ushort srcPort, int payloadLen, IReadOnlyList<CustomFilter>? customFilters = null)
    {
        if (preset == FilterPreset.TCP) return protocol == "TCP";
        if (preset == FilterPreset.UDP) return protocol == "UDP";
        if (protocol != "UDP")
        {
            if (preset == FilterPreset.Custom && customFilters != null)
            {
                foreach (var cf in customFilters)
                    if (!cf.UdpOnly && ((destPort >= cf.MinPort && destPort <= cf.MaxPort) || (srcPort >= cf.MinPort && srcPort <= cf.MaxPort)))
                        return true;
            }
            return false;
        }

        return MatchPort(preset, destPort, payloadLen, customFilters) || MatchPort(preset, srcPort, payloadLen, customFilters);
    }

    private static bool MatchPort(FilterPreset preset, ushort destPort, int payloadLen, IReadOnlyList<CustomFilter>? customFilters)
    {
        switch (preset)
        {
            case FilterPreset.Fortnite: return destPort >= 9000 && destPort <= 9100;
            case FilterPreset.CallOfDuty: return destPort == 3074 || (destPort >= 3478 && destPort <= 3480) || (destPort >= 4379 && destPort <= 4380) || (destPort >= 27000 && destPort <= 27031) || destPort == 28960;
            case FilterPreset.Valorant: return (destPort >= 5000 && destPort <= 5500) || (destPort >= 7000 && destPort <= 8000) || (destPort >= 8180 && destPort <= 8181);
            case FilterPreset.RainbowSixSiege: return destPort == 3074 || destPort == 3658 || destPort == 6015 || destPort == 6115 || destPort == 6150 || (destPort >= 10000 && destPort <= 10099);
            case FilterPreset.PUBG: return destPort >= 7080 && destPort <= 8000;
            case FilterPreset.CSGO: return destPort >= 27000 && destPort <= 27036;
            case FilterPreset.Overwatch: return (destPort >= 26000 && destPort <= 26600) || destPort == 6250;
            case FilterPreset.Battlefield:
                return destPort == 3659 || (destPort >= 14000 && destPort <= 14016) ||
                       destPort == 18000 || (destPort >= 21000 && destPort <= 21999) ||
                       (destPort >= 22990 && destPort <= 24000) || (destPort >= 25200 && destPort <= 25300);
            case FilterPreset.Halo: return destPort == 3074 || destPort == 3075;
            case FilterPreset.Destiny: return destPort == 3074 || destPort == 3097 || destPort == 3480;
            case FilterPreset.GTAOnline: return destPort == 6672 || (destPort >= 61455 && destPort <= 61458);
            case FilterPreset.RDR2Online: return destPort == 6672 || (destPort >= 61455 && destPort <= 61458);
            case FilterPreset.Rust: return (destPort >= 28015 && destPort <= 28016) || destPort == 28083;
            case FilterPreset.GTAVConsole: return destPort == 3074 || destPort == 6672 || (destPort >= 61455 && destPort <= 61458);
            case FilterPreset.ARK: return (destPort >= 7777 && destPort <= 7778) || (destPort >= 27015 && destPort <= 27016);
            case FilterPreset.DayZ: return (destPort >= 2302 && destPort <= 2305) || destPort == 27016;
            case FilterPreset.Minecraft: return destPort >= 19132 && destPort <= 19133;
            case FilterPreset.FIFA: return destPort == 3659 || (destPort >= 9000 && destPort <= 9999) || (destPort >= 14000 && destPort <= 14016);
            case FilterPreset.NBA2K: return destPort == 3074 || (destPort >= 5000 && destPort <= 5500) || (destPort >= 3478 && destPort <= 3480);
            case FilterPreset.DeadByDaylight: return (destPort >= 27000 && destPort <= 27200) || (destPort >= 8010 && destPort <= 8400);
            case FilterPreset.SeaOfThieves: return destPort == 3074 || (destPort >= 3478 && destPort <= 3480);
            case FilterPreset.Tekken: return destPort == 3074;
            case FilterPreset.MortalKombat: return destPort == 3074;
            case FilterPreset.Discord: return (destPort >= 3478 && destPort <= 3480) || (destPort >= 19000 && destPort <= 19999);
            case FilterPreset.RecRoom: return destPort == 5056;
            case FilterPreset.PSNParty:
            {
                var p = destPort.ToString();
                return payloadLen == 64 && p.Length == 5 && (p.StartsWith('5') || p.StartsWith('6'));
            }
            case FilterPreset.XboxPartyBETA: return payloadLen == 56;
            case FilterPreset.RocketLeague: return payloadLen == 80;
            case FilterPreset.ApexLegends:
            {
                var p = destPort.ToString();
                return p.Length == 5 && (p.StartsWith("37") || p.StartsWith("39"));
            }
            case FilterPreset.Custom:
                if (customFilters == null) return false;
                foreach (var cf in customFilters)
                    if (destPort >= cf.MinPort && destPort <= cf.MaxPort) return true;
                return false;
            default: return false;
        }
    }

    public static (bool matched, FilterAction action, string label, bool isPsn, bool isXbox) EvaluateFull(PacketSample pkt, AppSettings settings)
    {
        if (pkt.Protocol == "UDP" && !settings.ShowUdpPackets)
            return (true, FilterAction.Discard, "", false, false);
        if (pkt.Protocol == "TCP" && !settings.ShowTcpPackets)
            return (true, FilterAction.Discard, "", false, false);

        if (settings.Ports is { Count: > 0 })
        {
            var hit = settings.Ports.Contains(pkt.DestPort) || settings.Ports.Contains(pkt.SourcePort);
            if (!settings.PortsInverse && hit) return (true, FilterAction.Discard, "", false, false);
            if (settings.PortsInverse && !hit) return (true, FilterAction.Discard, "", false, false);
        }

        var active = settings.ActiveGameFilters;
        var actions = settings.FilterActions;
        var highlightLabel = "";
        var matched = false;
        var isPsn = false;
        var isXbox = false;

        if (active != null)
        {
            foreach (var preset in active)
            {
                if (!MatchesPreset(preset, pkt.Protocol, pkt.DestPort, pkt.SourcePort, pkt.PayloadLength, settings.CustomFilters))
                    continue;
                var act = actions != null && actions.TryGetValue(preset, out var a) ? a : FilterAction.Highlight;
                if (act == FilterAction.Discard)
                    return (true, FilterAction.Discard, "", false, false);
                matched = true;
                var meta = FilterRegistry.Get(preset);
                if (meta.Platforms.Contains(FilterPlatform.PlayStation) || preset == FilterPreset.PSNParty)
                    isPsn = true;
                if (meta.Platforms.Contains(FilterPlatform.Xbox) || preset == FilterPreset.XboxPartyBETA)
                    isXbox = true;
                if (string.IsNullOrEmpty(highlightLabel))
                    highlightLabel = meta.DisplayName;
            }
        }

        if (settings.UserFilters != null)
        {
            foreach (var f in settings.UserFilters)
            {
                if (!f.IsActive) continue;
                var isTcp = pkt.Protocol == "TCP";
                var isUdp = pkt.Protocol == "UDP";
                if (f.Protocol == FilterProtocol.Tcp && !isTcp) continue;
                if (f.Protocol == FilterProtocol.Udp && !isUdp) continue;
                if ((f.PortStart > 0 || f.PortEnd < 65535) &&
                    (pkt.DestPort < f.PortStart || pkt.DestPort > f.PortEnd) &&
                    (pkt.SourcePort < f.PortStart || pkt.SourcePort > f.PortEnd))
                    continue;
                if ((f.LenMin > 0 || f.LenMax < 65535) && (pkt.Length < f.LenMin || pkt.Length > f.LenMax)) continue;
                if (f.IpCidrs.Count > 0 && !f.IpCidrs.Any(c => IpInCidr(pkt.SourceIp, c) || IpInCidr(pkt.DestIp, c))) continue;
                if (f.BytesPatternsHex.Count > 0 && (pkt.Payload == null || !f.BytesPatternsHex.Any(h => PayloadContainsHex(pkt.Payload, h)))) continue;

                if (f.Action == FilterAction.Discard)
                    return (true, FilterAction.Discard, "", false, false);
                matched = true;
                if (string.IsNullOrEmpty(highlightLabel))
                    highlightLabel = f.Name;
            }
        }

        return matched ? (true, FilterAction.Highlight, highlightLabel, isPsn, isXbox) : (false, FilterAction.Highlight, "", false, false);
    }

    public static (bool matched, FilterAction action, string label) Evaluate(PacketSample pkt, AppSettings settings)
    {
        var (m, a, l, _, _) = EvaluateFull(pkt, settings);
        return (m, a, l);
    }

    public static bool IpInCidr(IPAddress ip, string cidr)
    {
        if (string.IsNullOrWhiteSpace(cidr)) return false;
        cidr = cidr.Trim();
        var slash = cidr.IndexOf('/');
        if (slash < 0)
            return IPAddress.TryParse(cidr, out var single) && single.Equals(ip);

        if (!IPAddress.TryParse(cidr[..slash], out var netIp) || !int.TryParse(cidr[(slash + 1)..], out var prefix))
            return false;

        var ipBytes = ip.GetAddressBytes();
        var netBytes = netIp.GetAddressBytes();
        if (ipBytes.Length != netBytes.Length) return false;

        var fullBytes = prefix / 8;
        var remBits = prefix % 8;
        for (int i = 0; i < fullBytes && i < ipBytes.Length; i++)
            if (ipBytes[i] != netBytes[i]) return false;
        if (remBits > 0 && fullBytes < ipBytes.Length)
        {
            var mask = (byte)(0xFF << (8 - remBits));
            if ((ipBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask)) return false;
        }
        return true;
    }

    public static bool PayloadContainsHex(byte[] payload, string hexPattern)
    {
        if (payload.Length == 0 || string.IsNullOrWhiteSpace(hexPattern)) return false;
        var hex = hexPattern.Replace(" ", "").Replace("0x", "").Replace("0X", "").Replace(",", "").Replace("-", "");
        if (hex.Length == 0 || hex.Length % 2 != 0) return false;
        var len = hex.Length / 2;
        if (len > payload.Length) return false;
        var needle = new byte[len];
        for (int i = 0; i < len; i++)
            if (!byte.TryParse(hex.AsSpan(i * 2, 2), NumberStyles.HexNumber, null, out needle[i]))
                return false;

        for (int i = 0; i <= payload.Length - len; i++)
        {
            var ok = true;
            for (int j = 0; j < len; j++)
            {
                if (payload[i + j] != needle[j]) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    }
}
