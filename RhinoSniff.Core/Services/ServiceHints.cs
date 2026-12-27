namespace RhinoSniff.Core.Services;

public static class ServiceHints
{
    private static readonly Dictionary<int, string> Map = new()
    {
        [21] = "ftp", [22] = "ssh", [23] = "telnet", [25] = "smtp", [53] = "dns",
        [67] = "dhcp", [68] = "dhcp", [80] = "http", [110] = "pop3", [123] = "ntp",
        [135] = "msrpc", [137] = "netbios", [138] = "netbios", [139] = "netbios-ssn",
        [143] = "imap", [161] = "snmp", [389] = "ldap", [443] = "https", [445] = "smb",
        [465] = "smtps", [500] = "isakmp", [514] = "syslog", [515] = "lpd",
        [587] = "submission", [636] = "ldaps", [993] = "imaps", [995] = "pop3s",
        [1194] = "openvpn", [1433] = "mssql", [1521] = "oracle", [1723] = "pptp",
        [2049] = "nfs", [3074] = "xbox-live", [3128] = "http-proxy",
        [3306] = "mysql", [3389] = "rdp", [3478] = "stun", [3479] = "psn",
        [3480] = "psn", [5000] = "upnp", [5060] = "sip", [5353] = "mdns",
        [5432] = "postgresql", [5900] = "vnc", [6379] = "redis", [6672] = "gta-online",
        [8080] = "http-alt", [8443] = "https-alt", [9000] = "fortnite",
        [19132] = "minecraft-bedrock", [25565] = "minecraft", [27015] = "source", [28015] = "rust"
    };

    public static string Lookup(int port) => Map.TryGetValue(port, out var s) ? s : "";
}
