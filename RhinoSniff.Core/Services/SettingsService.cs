using Newtonsoft.Json;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Core.Services;

public class SettingsService
{
    private readonly object _lock = new();
    public AppSettings Current { get; private set; }

    public SettingsService()
    {
        Current = Load();
    }

    public AppSettings Load()
    {
        try
        {
            if (File.Exists(AppPaths.SettingsFile))
            {
                var json = File.ReadAllText(AppPaths.SettingsFile);
                var loaded = JsonConvert.DeserializeObject<AppSettings>(json);
                if (loaded != null) return loaded;
            }
        }
        catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] Settings load failed: {ex.Message}"); }
        return new AppSettings();
    }

    public void Save()
    {
        lock (_lock)
        {
            try
            {
                var json = JsonConvert.SerializeObject(Current, Formatting.Indented);
                File.WriteAllText(AppPaths.SettingsFile, json);
            }
            catch (Exception ex) { Console.Error.WriteLine($"[RhinoSniff] Settings save failed: {ex.Message}"); }
        }
    }
}
