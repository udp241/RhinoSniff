using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Platform.Linux;

public sealed class LinuxTrafficControlProvider : ITrafficControlProvider
{
    private AdapterInfo? _activeAdapter;
    public bool IsRunning { get; private set; }
    public string StatusMessage { get; private set; } = "Idle";
    public event Action<TrafficStats>? StatsUpdated;
    public event Action<string>? StatusChanged;

    public async Task<bool> StartAsync(AdapterInfo adapter, IReadOnlyList<TrafficRule> rules, CancellationToken ct = default)
    {
        await StopAsync().ConfigureAwait(false);
        var enabled = rules.Where(r => r.Enabled).ToList();
        if (enabled.Count == 0)
        {
            SetStatus("Enable at least one rule.");
            return false;
        }

        var parts = new List<string>();
        foreach (var r in enabled)
        {
            switch (r.Action)
            {
                case TrafficAction.Lag:
                    parts.Add(r.JitterMs > 0 ? $"delay {r.DelayMs}ms {r.JitterMs}ms" : $"delay {r.DelayMs}ms");
                    break;
                case TrafficAction.Drop:
                    parts.Add($"loss {r.ChancePercent:0.#}%");
                    break;
                case TrafficAction.Duplicate:
                    parts.Add($"duplicate {Math.Clamp(r.ChancePercent, 1, 100):0.#}%");
                    break;
                case TrafficAction.Reorder:
                    parts.Add($"delay 25ms reorder {Math.Clamp(r.ChancePercent, 1, 100):0.#}%");
                    break;
                case TrafficAction.Throttle:
                    parts.Add($"rate {Math.Max(1, r.ThrottleKbps)}kbit");
                    break;
            }
        }

        var args = $"qdisc replace dev {adapter.Name} root netem {string.Join(" ", parts)}";
        var (code, _, err) = await ProcessRunner.RunAsync("tc", args, ct).ConfigureAwait(false);
        if (code != 0)
        {
            SetStatus(string.IsNullOrWhiteSpace(err) ? "tc requires root privileges." : err.Trim().Split('\n')[0]);
            return false;
        }

        _activeAdapter = adapter;
        IsRunning = true;
        SetStatus($"Applied netem on {adapter.Name}: {string.Join(" ", parts)}");
        StatsUpdated?.Invoke(new TrafficStats { Processed = enabled.Count });
        return true;
    }

    public void UpdateRules(IReadOnlyList<TrafficRule> rules)
    {
        if (IsRunning && _activeAdapter != null)
            _ = StartAsync(_activeAdapter, rules);
    }

    public async Task StopAsync()
    {
        if (_activeAdapter != null)
        {
            await ProcessRunner.RunAsync("tc", $"qdisc del dev {_activeAdapter.Name} root").ConfigureAwait(false);
            _activeAdapter = null;
        }
        IsRunning = false;
        SetStatus("Idle");
    }

    private void SetStatus(string msg)
    {
        StatusMessage = msg;
        StatusChanged?.Invoke(msg);
    }

    public void Dispose() => _ = StopAsync();
}
