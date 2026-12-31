using Newtonsoft.Json;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Core.Services;

public class IpStorageService
{
    private readonly object _lock = new();
    private List<IpStorageEntry> _entries;

    public IpStorageService()
    {
        _entries = Load();
    }

    public IReadOnlyList<IpStorageEntry> GetAll()
    {
        lock (_lock) return _entries.OrderByDescending(e => e.CreatedUtc).ToList();
    }

    public void AddOrUpdate(string ip, string comment)
    {
        if (string.IsNullOrWhiteSpace(ip)) return;
        ip = ip.Trim();
        lock (_lock)
        {
            var existing = _entries.FirstOrDefault(e => e.Ip.Equals(ip, StringComparison.OrdinalIgnoreCase));
            if (existing != null)
            {
                existing.Comment = comment ?? "";
            }
            else
            {
                _entries.Add(new IpStorageEntry
                {
                    Ip = ip,
                    Comment = comment ?? "",
                    CreatedUtc = DateTime.UtcNow
                });
            }
            SaveLocked();
        }
    }

    public void Remove(string ip)
    {
        lock (_lock)
        {
            _entries.RemoveAll(e => e.Ip.Equals(ip, StringComparison.OrdinalIgnoreCase));
            SaveLocked();
        }
    }

    private List<IpStorageEntry> Load()
    {
        try
        {
            if (File.Exists(AppPaths.IpStorageFile))
            {
                var list = JsonConvert.DeserializeObject<List<IpStorageEntry>>(File.ReadAllText(AppPaths.IpStorageFile));
                if (list != null) return list;
            }
        }
        catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] IP storage load failed: {ex.Message}"); }
        return new List<IpStorageEntry>();
    }

    private void SaveLocked()
    {
        try
        {
            File.WriteAllText(AppPaths.IpStorageFile, JsonConvert.SerializeObject(_entries, Formatting.Indented));
        }
        catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] IP storage save failed: {ex.Message}"); }
    }
}
