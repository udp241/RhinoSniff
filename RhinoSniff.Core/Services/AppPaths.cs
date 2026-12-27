namespace RhinoSniff.Core.Services;

public static class AppPaths
{
    public static string DataDir
    {
        get
        {
            var root = OperatingSystem.IsWindows()
                ? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
                : Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            if (string.IsNullOrWhiteSpace(root))
                root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config");
            var dir = Path.Combine(root, "RhinoSniff");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    public static string SettingsFile => Path.Combine(DataDir, "settings-avalonia.json");
    public static string IpStorageFile => Path.Combine(DataDir, "ip_storage.json");
    public static string GeoCacheFile => Path.Combine(DataDir, "geo_cache.json");
}
