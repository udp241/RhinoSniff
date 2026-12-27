using System.Collections.Concurrent;
using RhinoSniff.Core.Interfaces;
using RhinoSniff.Core.Models;
#if HAS_WINDIVERT
using SharpDivert;
#endif

namespace RhinoSniff.Platform.Windows;

public sealed class WindowsTrafficControlProvider : ITrafficControlProvider
{
#if HAS_WINDIVERT
    private WinDivert? _divert;
    private Thread? _receiveThread;
    private Timer? _lagTimer;
    private Timer? _reorderTimer;
    private Timer? _throttleTimer;
    private Timer? _statsTimer;
    private volatile bool _running;
    private List<TrafficRule> _rules = new();

    private long _processed, _dropped, _delayed, _reordered, _duplicated, _throttled;

    private readonly ConcurrentDictionary<TrafficRule, BurstState> _burstStates = new();
    private readonly ConcurrentQueue<DeferredPacket> _lagQueue = new();
    private readonly ConcurrentDictionary<TrafficRule, ConcurrentQueue<DeferredPacket>> _reorderBuffers = new();
    private readonly ConcurrentDictionary<TrafficRule, TokenBucket> _throttleBuckets = new();
    private readonly ConcurrentDictionary<TrafficRule, ConcurrentQueue<DeferredPacket>> _throttleQueues = new();
    private readonly ThreadLocal<Random> _rng = new(() => new Random());
#endif

    public bool IsRunning { get; private set; }
    public string StatusMessage { get; private set; } = "Idle";
    public event Action<TrafficStats>? StatsUpdated;
    public event Action<string>? StatusChanged;

    public Task<bool> StartAsync(AdapterInfo adapter, IReadOnlyList<TrafficRule> rules, CancellationToken ct = default)
    {
        var enabled = rules.Where(r => r.Enabled).ToList();
        if (enabled.Count == 0)
        {
            SetStatus("Enable at least one rule.");
            return Task.FromResult(false);
        }

#if HAS_WINDIVERT
        if (!OperatingSystem.IsWindows())
        {
            SetStatus("WinDivert traffic control only runs on Windows.");
            return Task.FromResult(false);
        }

        if (IsRunning)
            StopInternal();

        try
        {
            _rules = new List<TrafficRule>(rules);
            _processed = _dropped = _delayed = _reordered = _duplicated = _throttled = 0;

            foreach (var rule in enabled.Where(r => r.BurstEnabled))
                _burstStates[rule] = new BurstState(Math.Max(1, rule.BurstOnMs), Math.Max(1, rule.BurstOffMs));

            foreach (var rule in enabled.Where(r => r.Action == TrafficAction.Throttle))
                _throttleBuckets[rule] = new TokenBucket(Math.Max(1, rule.ThrottleKbps));

            _divert = new WinDivert("ip", WinDivert.Layer.Network, 0, 0);
            _running = true;
            IsRunning = true;

            _receiveThread = new Thread(ReceiveLoop)
            {
                Name = "TrafficControl-Recv",
                IsBackground = true,
                Priority = ThreadPriority.AboveNormal
            };
            _receiveThread.Start();

            _lagTimer = new Timer(_ => DrainLagQueue(), null, 0, 5);
            _reorderTimer = new Timer(_ => FlushReorderBuffers(), null, 20, 20);
            _throttleTimer = new Timer(_ => DrainThrottleQueue(), null, 0, 10);
            _statsTimer = new Timer(_ => FireStats(), null, 200, 200);

            SetStatus($"WinDivert active with {enabled.Count} rule(s).");
            return Task.FromResult(true);
        }
        catch (Exception ex)
        {
            StopInternal();
            SetStatus($"WinDivert failed (run as Administrator): {ex.Message}");
            return Task.FromResult(false);
        }
#else
        SetStatus("WinDivert is only compiled into Windows builds.");
        return Task.FromResult(false);
#endif
    }

    public void UpdateRules(IReadOnlyList<TrafficRule> rules)
    {
#if HAS_WINDIVERT
        var snapshot = new List<TrafficRule>(rules);
        foreach (var rule in snapshot.Where(r => r.Enabled && r.BurstEnabled))
            _burstStates.GetOrAdd(rule, r => new BurstState(Math.Max(1, r.BurstOnMs), Math.Max(1, r.BurstOffMs)));
        foreach (var rule in snapshot.Where(r => r.Enabled && r.Action == TrafficAction.Throttle))
            _throttleBuckets.GetOrAdd(rule, r => new TokenBucket(Math.Max(1, r.ThrottleKbps)));
        _rules = snapshot;
#endif
    }

    public Task StopAsync()
    {
#if HAS_WINDIVERT
        StopInternal();
#else
        IsRunning = false;
#endif
        SetStatus("Idle");
        return Task.CompletedTask;
    }

    private void SetStatus(string msg)
    {
        StatusMessage = msg;
        StatusChanged?.Invoke(msg);
    }

    public void Dispose()
    {
#if HAS_WINDIVERT
        StopInternal();
#endif
    }

#if HAS_WINDIVERT
    private void StopInternal()
    {
        _running = false;
        IsRunning = false;

        _statsTimer?.Dispose();
        _lagTimer?.Dispose();
        _reorderTimer?.Dispose();
        _throttleTimer?.Dispose();
        _statsTimer = _lagTimer = _reorderTimer = _throttleTimer = null;

        try { _divert?.Dispose(); } catch { }
        _divert = null;

        while (_lagQueue.TryDequeue(out _)) { }
        foreach (var q in _throttleQueues.Values)
            while (q.TryDequeue(out _)) { }
        _throttleQueues.Clear();
        _reorderBuffers.Clear();
        _burstStates.Clear();
        _throttleBuckets.Clear();

        try { _receiveThread?.Join(1500); } catch { }
        _receiveThread = null;
        FireStats();
    }

    private void ReceiveLoop()
    {
        var recvBuf = new byte[WinDivert.MTUMax];
        var addrBuf = new WinDivertAddress[1];

        while (_running)
        {
            try
            {
                var divert = _divert;
                if (divert == null) break;

                var (recvLen, _) = divert.RecvEx(recvBuf.AsSpan(), addrBuf.AsSpan());
                if (recvLen == 0) continue;

                Interlocked.Increment(ref _processed);

                var packetData = new byte[recvLen];
                Buffer.BlockCopy(recvBuf, 0, packetData, 0, (int)recvLen);
                var addr = addrBuf[0];
                var info = ParsePacket(packetData, addr);

                TrafficRule? matched = null;
                foreach (var rule in _rules)
                {
                    if (!rule.Enabled) continue;
                    if (Matches(rule, info))
                    {
                        matched = rule;
                        break;
                    }
                }

                if (matched == null)
                {
                    Reinject(packetData, addr);
                    continue;
                }

                if (matched.BurstEnabled && _burstStates.TryGetValue(matched, out var bs) && !bs.IsActive)
                {
                    Reinject(packetData, addr);
                    continue;
                }

                var rng = _rng.Value!;
                if (matched.ChancePercent < 100 && rng.NextDouble() * 100.0 >= matched.ChancePercent)
                {
                    Reinject(packetData, addr);
                    continue;
                }

                switch (matched.Action)
                {
                    case TrafficAction.Drop:
                        Interlocked.Increment(ref _dropped);
                        break;

                    case TrafficAction.Lag:
                        Interlocked.Increment(ref _delayed);
                        var delayMs = matched.DelayMs;
                        if (matched.JitterMs > 0)
                            delayMs = Math.Max(0, delayMs + rng.Next(-matched.JitterMs, matched.JitterMs + 1));
                        _lagQueue.Enqueue(new DeferredPacket(packetData, addr, Environment.TickCount64 + delayMs));
                        break;

                    case TrafficAction.Throttle:
                        Interlocked.Increment(ref _throttled);
                        if (_throttleBuckets.TryGetValue(matched, out var bucket) && bucket.TryConsume(packetData.Length))
                        {
                            Reinject(packetData, addr);
                        }
                        else
                        {
                            var q = _throttleQueues.GetOrAdd(matched, _ => new ConcurrentQueue<DeferredPacket>());
                            q.Enqueue(new DeferredPacket(packetData, addr, Environment.TickCount64 + 10));
                        }
                        break;

                    case TrafficAction.Reorder:
                        if (matched.ReorderPercent >= 100 || rng.Next(100) < matched.ReorderPercent)
                        {
                            Interlocked.Increment(ref _reordered);
                            var buf = _reorderBuffers.GetOrAdd(matched, _ => new ConcurrentQueue<DeferredPacket>());
                            buf.Enqueue(new DeferredPacket(packetData, addr, Environment.TickCount64 + Math.Max(10, matched.ReorderWindowMs)));
                        }
                        else
                        {
                            Reinject(packetData, addr);
                        }
                        break;

                    case TrafficAction.Duplicate:
                        Reinject(packetData, addr);
                        var copies = Math.Clamp(matched.DuplicateCount, 1, 5);
                        if (matched.DuplicatePercent >= 100 || rng.Next(100) < matched.DuplicatePercent)
                        {
                            for (int c = 0; c < copies; c++)
                            {
                                Interlocked.Increment(ref _duplicated);
                                var copy = new byte[packetData.Length];
                                Buffer.BlockCopy(packetData, 0, copy, 0, packetData.Length);
                                if (matched.DuplicateDelayMs > 0)
                                    _lagQueue.Enqueue(new DeferredPacket(copy, addr, Environment.TickCount64 + matched.DuplicateDelayMs));
                                else
                                    Reinject(copy, addr);
                            }
                        }
                        break;
                }
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                if (!_running) break;
            }
        }
    }

    private struct PacketInfo
    {
        public string SrcIpStr;
        public string DstIpStr;
        public byte Protocol;
        public ushort SrcPort;
        public ushort DstPort;
        public bool Outbound;
    }

    private static PacketInfo ParsePacket(byte[] data, WinDivertAddress addr)
    {
        var info = new PacketInfo { Outbound = addr.Outbound, SrcIpStr = "", DstIpStr = "" };
        if (data.Length < 20) return info;

        var ihl = (byte)((data[0] & 0x0F) * 4);
        info.Protocol = data[9];
        info.SrcIpStr = $"{data[12]}.{data[13]}.{data[14]}.{data[15]}";
        info.DstIpStr = $"{data[16]}.{data[17]}.{data[18]}.{data[19]}";

        if ((info.Protocol == 6 || info.Protocol == 17) && data.Length >= ihl + 4)
        {
            info.SrcPort = (ushort)((data[ihl] << 8) | data[ihl + 1]);
            info.DstPort = (ushort)((data[ihl + 2] << 8) | data[ihl + 3]);
        }

        return info;
    }

    private static bool Matches(TrafficRule rule, PacketInfo pkt)
    {
        if (rule.Protocol == TrafficProtocol.TCP && pkt.Protocol != 6) return false;
        if (rule.Protocol == TrafficProtocol.UDP && pkt.Protocol != 17) return false;
        if (rule.Direction == TrafficDirection.Inbound && pkt.Outbound) return false;
        if (rule.Direction == TrafficDirection.Outbound && !pkt.Outbound) return false;

        switch (rule.TargetMode)
        {
            case TrafficTargetMode.SpecificIPs:
                if (rule.TargetIPs.Count == 0) return false;
                if (!rule.TargetIPs.Any(ip => ip == pkt.SrcIpStr || ip == pkt.DstIpStr))
                    return false;
                break;

            case TrafficTargetMode.Filter:
                if (!MatchesFilter(rule.FilterPreset, pkt))
                    return false;
                break;
        }

        if (rule.Ports.Count > 0 && !rule.Ports.Any(pe => pe.Contains(pkt.SrcPort) || pe.Contains(pkt.DstPort)))
            return false;

        return true;
    }

    private static bool MatchesFilter(FilterPreset preset, PacketInfo pkt)
    {
        var meta = FilterRegistry.Get(preset);
        if (meta.Protocol == FilterProtocol.Tcp && pkt.Protocol != 6) return false;
        if (meta.Protocol == FilterProtocol.Udp && pkt.Protocol != 17) return false;

        var ports = GetFilterPorts(preset);
        if (ports == null || ports.Length == 0) return true;
        return ports.Any(r => (pkt.SrcPort >= r.lo && pkt.SrcPort <= r.hi) || (pkt.DstPort >= r.lo && pkt.DstPort <= r.hi));
    }

    private static (ushort lo, ushort hi)[]? GetFilterPorts(FilterPreset p) => p switch
    {
        FilterPreset.ARK => new[] { ((ushort)7777, (ushort)7778), ((ushort)27015, (ushort)27016) },
        FilterPreset.DayZ => new[] { ((ushort)2302, (ushort)2305), ((ushort)27016, (ushort)27016) },
        FilterPreset.Minecraft => new[] { ((ushort)19132, (ushort)19133) },
        FilterPreset.RocketLeague => new[] { ((ushort)7000, (ushort)9000) },
        FilterPreset.FIFA => new[] { ((ushort)3659, (ushort)3659), ((ushort)9000, (ushort)9999), ((ushort)14000, (ushort)14016) },
        FilterPreset.NBA2K => new[] { ((ushort)3074, (ushort)3074), ((ushort)5000, (ushort)5500), ((ushort)3478, (ushort)3480) },
        FilterPreset.DeadByDaylight => new[] { ((ushort)27000, (ushort)27200), ((ushort)8010, (ushort)8400) },
        FilterPreset.SeaOfThieves => new[] { ((ushort)3074, (ushort)3074), ((ushort)3478, (ushort)3480) },
        FilterPreset.RecRoom => new[] { ((ushort)5056, (ushort)5056) },
        FilterPreset.Tekken => new[] { ((ushort)3074, (ushort)3074) },
        FilterPreset.MortalKombat => new[] { ((ushort)3074, (ushort)3074) },
        FilterPreset.GTAVConsole => new[] { ((ushort)3074, (ushort)3074), ((ushort)6672, (ushort)6672), ((ushort)61455, (ushort)61458) },
        _ => null
    };

    private void Reinject(byte[] data, WinDivertAddress addr)
    {
        try
        {
            var addrSpan = new WinDivertAddress[] { addr };
            _divert?.SendEx(data.AsSpan(), addrSpan.AsSpan());
        }
        catch { }
    }

    private void DrainLagQueue()
    {
        if (!_running) return;
        var now = Environment.TickCount64;
        while (_lagQueue.TryPeek(out var pkt) && pkt.ReleaseAt <= now)
        {
            if (_lagQueue.TryDequeue(out pkt))
                Reinject(pkt.Data, pkt.Address);
        }
    }

    private void FlushReorderBuffers()
    {
        if (!_running) return;
        var now = Environment.TickCount64;
        foreach (var kvp in _reorderBuffers)
        {
            var queue = kvp.Value;
            if (queue.IsEmpty) continue;
            if (!queue.TryPeek(out var head) || head.ReleaseAt > now) continue;

            var batch = new List<DeferredPacket>();
            while (queue.TryPeek(out var pkt) && pkt.ReleaseAt <= now)
            {
                if (queue.TryDequeue(out pkt)) batch.Add(pkt);
                else break;
            }
            if (batch.Count == 0) continue;
            if (batch.Count == 1)
            {
                Reinject(batch[0].Data, batch[0].Address);
                continue;
            }
            var rng = _rng.Value!;
            for (int i = batch.Count - 1; i > 0; i--)
            {
                int j = rng.Next(i + 1);
                (batch[i], batch[j]) = (batch[j], batch[i]);
            }
            foreach (var p in batch) Reinject(p.Data, p.Address);
        }
    }

    private void DrainThrottleQueue()
    {
        if (!_running) return;
        var now = Environment.TickCount64;
        foreach (var kvp in _throttleQueues)
        {
            var queue = kvp.Value;
            if (queue.IsEmpty || !_throttleBuckets.TryGetValue(kvp.Key, out var bucket)) continue;
            int attempts = 0;
            while (queue.TryPeek(out var pkt) && attempts++ < 50)
            {
                if (pkt.ReleaseAt > now || !bucket.TryConsume(pkt.Data.Length)) break;
                if (queue.TryDequeue(out pkt))
                    Reinject(pkt.Data, pkt.Address);
            }
        }
    }

    private void FireStats()
    {
        StatsUpdated?.Invoke(new TrafficStats
        {
            Processed = _processed,
            Dropped = _dropped,
            Delayed = _delayed,
            Reordered = _reordered,
            Duplicated = _duplicated,
            Throttled = _throttled
        });
    }


    private readonly struct DeferredPacket
    {
        public readonly byte[] Data;
        public readonly WinDivertAddress Address;
        public readonly long ReleaseAt;

        public DeferredPacket(byte[] data, WinDivertAddress address, long releaseAt)
        {
            Data = data;
            Address = address;
            ReleaseAt = releaseAt;
        }
    }

    private sealed class BurstState
    {
        private readonly int _onMs;
        private readonly int _offMs;
        private long _nextToggle;
        private bool _on = true;

        public BurstState(int onMs, int offMs)
        {
            _onMs = Math.Max(1, onMs);
            _offMs = Math.Max(1, offMs);
            _nextToggle = Environment.TickCount64 + _onMs;
        }

        public bool IsActive
        {
            get
            {
                var now = Environment.TickCount64;
                if (now >= _nextToggle)
                {
                    _on = !_on;
                    _nextToggle = now + (_on ? _onMs : _offMs);
                }
                return _on;
            }
        }
    }

    private sealed class TokenBucket
    {
        private readonly double _rateBytesPerMs;
        private readonly double _maxTokens;
        private double _tokens;
        private long _lastRefill;

        public TokenBucket(int rateKbps)
        {
            _rateBytesPerMs = Math.Max(1, rateKbps) * 1000.0 / 8.0 / 1000.0;
            _maxTokens = Math.Max(Math.Max(1, rateKbps) * 1000.0 / 8.0, 1500);
            _tokens = _maxTokens;
            _lastRefill = Environment.TickCount64;
        }

        public bool TryConsume(int bytes)
        {
            Refill();
            if (_tokens >= bytes)
            {
                _tokens -= bytes;
                return true;
            }
            return false;
        }

        private void Refill()
        {
            var now = Environment.TickCount64;
            var elapsed = now - _lastRefill;
            if (elapsed <= 0) return;
            _tokens = Math.Min(_maxTokens, _tokens + elapsed * _rateBytesPerMs);
            _lastRefill = now;
        }
    }
#endif
}
