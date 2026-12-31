using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using Newtonsoft.Json.Linq;

namespace RhinoSniff.Core.Services;

public static class DohHttp
{
    private const string DohUrl = "https://1.1.1.1/dns-query";

    private static readonly HttpClient DohClient = new(new SocketsHttpHandler
    {
        UseProxy = false,
        UseCookies = false
    })
    {
        Timeout = TimeSpan.FromSeconds(8)
    };

    public static async Task<IPAddress?> ResolveAsync(string host, CancellationToken ct = default)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{DohUrl}?name={Uri.EscapeDataString(host)}&type=A");
            req.Headers.Accept.Clear();
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-json"));
            using var resp = await DohClient.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null;
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var doc = JObject.Parse(body);
            if (doc["Answer"] is not JArray answers) return null;
            foreach (var a in answers)
            {
                if ((int?)a["type"] == 1 && IPAddress.TryParse((string?)a["data"], out var ip))
                    return ip;
            }
        }
        catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] DoH resolve failed: {ex.Message}"); }
        return null;
    }

    public static HttpClient CreateClient(TimeSpan? timeout = null)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            UseCookies = false,
            ConnectCallback = async (ctx, ct) =>
            {
                var host = ctx.DnsEndPoint.Host;
                var port = ctx.DnsEndPoint.Port;
                IPAddress? ip = IPAddress.TryParse(host, out var parsed) ? parsed : null;
                if (ip == null)
                    ip = await ResolveAsync(host, ct).ConfigureAwait(false);
                if (ip == null)
                {
                    try
                    {
                        var addrs = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
                        var usable = addrs.Where(a => !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any) && !IPAddress.IsLoopback(a)).ToArray();
                        ip = usable.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? usable.FirstOrDefault();
                    }
                    catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] DoH request failed: {ex.Message}"); }
                }
                if (ip == null)
                    throw new SocketException((int)SocketError.HostNotFound);

                var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(ip, port, ct).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
            SslOptions = new SslClientAuthenticationOptions()
        };

        var client = new HttpClient(handler)
        {
            Timeout = timeout ?? TimeSpan.FromSeconds(12)
        };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("RhinoSniff", "3.0.4"));
        return client;
    }
}
