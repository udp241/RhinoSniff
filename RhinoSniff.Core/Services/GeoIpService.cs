using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Newtonsoft.Json;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Core.Services;

public class GeoIpService : IDisposable
{
    private const string BatchUrl = "http://ip-api.com/batch?fields=66846719";
    private const int BatchSize = 100;
    private const int BatchIntervalMs = 1200;

    private readonly HttpClient _http;
    private readonly ConcurrentDictionary<string, GeolocationCache> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<GeolocationResponse?>> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer _timer;
    private readonly object _saveLock = new();
    private int _processing;
    private bool _disposed;

    public int CacheCount => _cache.Count;

    public GeoIpService()
    {
        _http = DohHttp.CreateClient(TimeSpan.FromSeconds(15));
        LoadCache();
        _timer = new Timer(_ => _ = ProcessBatchAsync(), null, BatchIntervalMs, BatchIntervalMs);
    }

    public static bool IsPrivateOrSpecial(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) || ip.Equals(IPAddress.None))
            return true;

        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var b = ip.GetAddressBytes();
        if (b.Length == 4)
        {
            if (b[0] == 10) return true;
            if (b[0] == 127) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
            if (b[0] >= 224) return true;
            if (b[0] == 0) return true;
        }
        else if (b.Length == 16)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal) return true;
            if ((b[0] & 0xFE) == 0xFC) return true;
        }
        return false;
    }

    public GeolocationCache? TryGetCached(string ip) =>
        _cache.TryGetValue(ip, out var c) ? c : null;

    public async Task<GeolocationResponse?> LookupAsync(string ipStr, CancellationToken ct = default)
    {
        if (!IPAddress.TryParse(ipStr, out var ip) || IsPrivateOrSpecial(ip))
            return null;

        if (_cache.TryGetValue(ipStr, out var cached))
            return cached;

        var tcs = _pending.GetOrAdd(ipStr, _ => new TaskCompletionSource<GeolocationResponse?>(TaskCreationOptions.RunContinuationsAsynchronously));
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(25));
        try
        {
            var finished = await Task.WhenAny(tcs.Task, Task.Delay(Timeout.Infinite, cts.Token)).ConfigureAwait(false);
            if (finished == tcs.Task)
                return await tcs.Task.ConfigureAwait(false);
            return null;
        }
        catch
        {
            return null;
        }
    }

    public async Task<GeolocationResponse?> LookupDirectAsync(string input, CancellationToken ct = default)
    {
        var host = PacketMatcher.NormalizeHost(input);
        if (string.IsNullOrWhiteSpace(host)) return null;

        IPAddress? ip = IPAddress.TryParse(host, out var parsed) ? parsed : null;
        if (ip == null)
        {
            ip = await DohHttp.ResolveAsync(host, ct).ConfigureAwait(false);
            if (ip == null)
            {
                try
                {
                    var addrs = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
                    var usable = addrs.Where(a => !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any) && !IPAddress.IsLoopback(a)).ToArray();
                    ip = usable.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) ?? usable.FirstOrDefault();
                }
                catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] GeoIP lookup error (1): {ex.Message}"); }
            }
            if (ip == null) return null;
        }

        var ipStr = ip.ToString();
        if (_cache.TryGetValue(ipStr, out var cached))
            return cached;

        if (IsPrivateOrSpecial(ip))
        {
            return new GeolocationResponse
            {
                Query = ipStr,
                Status = "private",
                Country = "Local Network",
                Isp = "Private / LAN"
            };
        }

        var resp = await _http.GetStringAsync($"http://ip-api.com/json/{Uri.EscapeDataString(ipStr)}?fields=66846719", ct).ConfigureAwait(false);
        var geo = JsonConvert.DeserializeObject<GeolocationCache>(resp);
        if (geo != null && string.Equals(geo.Status, "success", StringComparison.OrdinalIgnoreCase))
        {
            geo.IpAddress = ipStr;
            geo.Query = ipStr;
            geo.CachedUtc = DateTime.UtcNow;
            _cache[ipStr] = geo;
            SaveCache();
        }
        return geo;
    }

    public void ClearCache()
    {
        _cache.Clear();
        try { if (File.Exists(AppPaths.GeoCacheFile)) File.Delete(AppPaths.GeoCacheFile); } catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] GeoIP lookup error (2): {ex.Message}"); }
    }

    private async Task ProcessBatchAsync()
    {
        if (_disposed || _pending.IsEmpty) return;
        if (Interlocked.CompareExchange(ref _processing, 1, 0) != 0) return;

        try
        {
            var batch = _pending.Keys.Take(BatchSize).ToList();
            if (batch.Count == 0) return;

            var payload = JsonConvert.SerializeObject(batch.Select(ip => new { query = ip }));
            using var content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync(BatchUrl, content).ConfigureAwait(false);
            if (resp.StatusCode == HttpStatusCode.Forbidden || (int)resp.StatusCode == 429)
            {
                await Task.Delay(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
                return;
            }

            if (!resp.IsSuccessStatusCode)
            {
                foreach (var ip in batch)
                    if (_pending.TryRemove(ip, out var fail)) fail.TrySetResult(null);
                return;
            }

            var body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            var results = JsonConvert.DeserializeObject<List<GeolocationCache>>(body) ?? new();
            var dirty = false;

            for (int i = 0; i < batch.Count; i++)
            {
                var ip = batch[i];
                var geo = i < results.Count ? results[i] : null;
                if (geo != null && string.Equals(geo.Status, "success", StringComparison.OrdinalIgnoreCase))
                {
                    geo.IpAddress = ip;
                    geo.CachedUtc = DateTime.UtcNow;
                    _cache[ip] = geo;
                    dirty = true;
                }
                if (_pending.TryRemove(ip, out var tcs))
                    tcs.TrySetResult(geo);
            }

            if (dirty) SaveCache();
        }
        catch
        {
            foreach (var kv in _pending.Take(BatchSize).ToList())
                if (_pending.TryRemove(kv.Key, out var tcs)) tcs.TrySetResult(null);
        }
        finally
        {
            Interlocked.Exchange(ref _processing, 0);
        }
    }

    private void LoadCache()
    {
        try
        {
            if (!File.Exists(AppPaths.GeoCacheFile)) return;
            var list = JsonConvert.DeserializeObject<List<GeolocationCache>>(File.ReadAllText(AppPaths.GeoCacheFile));
            if (list == null) return;
            foreach (var item in list)
            {
                if (!string.IsNullOrWhiteSpace(item.IpAddress))
                    _cache[item.IpAddress] = item;
            }
        }
        catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] GeoIP lookup error (3): {ex.Message}"); }
    }

    private void SaveCache()
    {
        lock (_saveLock)
        {
            try
            {
                var list = _cache.Values.ToList();
                File.WriteAllText(AppPaths.GeoCacheFile, JsonConvert.SerializeObject(list));
            }
            catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] GeoIP lookup error (4): {ex.Message}"); }
        }
    }

    public void Dispose()
    {
        _disposed = true;
        _timer.Dispose();
        _http.Dispose();
    }
}
