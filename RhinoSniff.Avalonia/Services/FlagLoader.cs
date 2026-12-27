using System.Collections.Concurrent;
using Avalonia.Media.Imaging;
using Avalonia.Platform;

namespace RhinoSniff.Avalonia.Services;

public static class FlagLoader
{
    private static readonly ConcurrentDictionary<string, Bitmap?> Cache = new(StringComparer.OrdinalIgnoreCase);

    private static readonly Dictionary<string, string> Aliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["United States"] = "United-States",
        ["United Kingdom"] = "United-Kingdom",
        ["South Korea"] = "South-Korea",
        ["North Korea"] = "North-Korea",
        ["Czechia"] = "Czech-Republic",
        ["Hong Kong"] = "Hong-Kong",
        ["New Zealand"] = "New-Zealand",
        ["South Africa"] = "South-Africa",
        ["Saudi Arabia"] = "Saudi-Arabia",
        ["United Arab Emirates"] = "United-Arab-Emirates",
        ["Russian Federation"] = "Russia",
        ["The Netherlands"] = "Netherlands",
        ["Costa Rica"] = "Costa-Rica",
        ["Puerto Rico"] = "Puerto-Rico",
        ["Dominican Republic"] = "Dominican-Republic",
        ["El Salvador"] = "El-Salvador",
        ["Sri Lanka"] = "Sri-Lanka",
        ["Taiwan"] = "Taiwan"
    };

    public static Bitmap? Load(string? countryName)
    {
        if (string.IsNullOrWhiteSpace(countryName)) return null;
        return Cache.GetOrAdd(countryName, name =>
        {
            var file = Aliases.TryGetValue(name, out var mapped) ? mapped : name.Replace(' ', '-');
            var uri = new Uri($"avares://RhinoSniff.Avalonia/Assets/Flags/{file}.png");
            try
            {
                if (!AssetLoader.Exists(uri)) return null;
                using var stream = AssetLoader.Open(uri);
                return new Bitmap(stream);
            }
            catch
            {
                return null;
            }
        });
    }
}
