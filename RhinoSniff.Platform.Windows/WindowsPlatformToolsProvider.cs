using System.Diagnostics;
using System.Runtime.CompilerServices;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Platform.Windows;

public sealed class WindowsPlatformToolsProvider : CommonToolsProvider
{
    public override async IAsyncEnumerable<string> TracerouteAsync(
        string target, int maxHops, [EnumeratorCancellation] CancellationToken ct = default)
    {
        var host = PacketMatcher.NormalizeHost(target);
        var psi = new ProcessStartInfo
        {
            FileName = "tracert",
            Arguments = $"-d -h {Math.Clamp(maxHops, 1, 64)} {host}",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var proc = Process.Start(psi);
        if (proc == null)
        {
            yield return "Failed to start tracert.";
            yield break;
        }

        while (!ct.IsCancellationRequested)
        {
            var line = await proc.StandardOutput.ReadLineAsync(ct).ConfigureAwait(false);
            if (line == null) break;
            yield return line;
        }

        try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
    }
}
