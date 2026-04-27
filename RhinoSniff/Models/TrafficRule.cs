using System.Collections.Generic;
using Newtonsoft.Json;
using Newtonsoft.Json.Converters;

namespace RhinoSniff.Models
{


    [JsonConverter(typeof(StringEnumConverter))]
    public enum TrafficTargetMode
    {
        AllTraffic,
        SpecificIPs,
        Filter
    }

    [JsonConverter(typeof(StringEnumConverter))]
    public enum TrafficAction
    {
        Drop,
        Lag,
        Throttle,
        Reorder,
        Duplicate
    }

    [JsonConverter(typeof(StringEnumConverter))]
    public enum TrafficProtocol
    {
        Any,
        TCP,
        UDP
    }

    [JsonConverter(typeof(StringEnumConverter))]
    public enum TrafficDirection
    {
        Both,
        Inbound,
        Outbound
    }


    public class PortEntry
    {
        [JsonProperty("Min")] public ushort MinPort { get; set; }
        [JsonProperty("Max")] public ushort MaxPort { get; set; }

        public PortEntry() { }
        public PortEntry(ushort single) { MinPort = single; MaxPort = single; }
        public PortEntry(ushort min, ushort max) { MinPort = min; MaxPort = max; }

        public bool IsSingle => MinPort == MaxPort;

        public bool Contains(ushort port) => port >= MinPort && port <= MaxPort;

        public override string ToString() => IsSingle ? MinPort.ToString() : $"{MinPort}-{MaxPort}";


        public static PortEntry TryParse(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return null;
            s = s.Trim();
            var dash = s.IndexOf('-');
            if (dash < 0)
            {
                return ushort.TryParse(s, out var p) ? new PortEntry(p) : null;
            }
            var left = s.Substring(0, dash);
            var right = s.Substring(dash + 1);
            if (ushort.TryParse(left, out var lo) && ushort.TryParse(right, out var hi) && lo <= hi)
                return new PortEntry(lo, hi);
            return null;
        }
    }


    public class TrafficRule
    {

        [JsonProperty("Name")]
        public string Name { get; set; } = "";

        [JsonProperty("Enabled")]
        public bool Enabled { get; set; } = true;


        [JsonProperty("TargetMode")]
        public TrafficTargetMode TargetMode { get; set; } = TrafficTargetMode.AllTraffic;


        [JsonProperty("TargetIPs")]
        public List<string> TargetIPs { get; set; } = new();


        [JsonProperty("FilterPreset")]
        public FilterPreset FilterPreset { get; set; } = FilterPreset.None;

        [JsonProperty("Protocol")]
        public TrafficProtocol Protocol { get; set; } = TrafficProtocol.Any;

        [JsonProperty("Direction")]
        public TrafficDirection Direction { get; set; } = TrafficDirection.Both;


        [JsonProperty("Ports")]
        public List<PortEntry> Ports { get; set; } = new();


        [JsonProperty("Action")]
        public TrafficAction Action { get; set; } = TrafficAction.Drop;


        [JsonProperty("Probability")]
        public int Probability { get; set; } = 100;


        [JsonProperty("BurstEnabled")]
        public bool BurstEnabled { get; set; }


        [JsonProperty("BurstOnMs")]
        public int BurstOnMs { get; set; } = 500;


        [JsonProperty("BurstOffMs")]
        public int BurstOffMs { get; set; } = 2000;


        [JsonProperty("DelayMs")]
        public int DelayMs { get; set; } = 100;


        [JsonProperty("JitterMs")]
        public int JitterMs { get; set; } = 0;


        [JsonProperty("RateKbps")]
        public int RateKbps { get; set; } = 1000;


        [JsonProperty("ReorderPercent")]
        public int ReorderPercent { get; set; } = 50;


        [JsonProperty("ReorderWindowMs")]
        public int ReorderWindowMs { get; set; } = 100;


        [JsonProperty("DuplicatePercent")]
        public int DuplicatePercent { get; set; } = 50;


        [JsonProperty("DuplicateDelayMs")]
        public int DuplicateDelayMs { get; set; } = 0;


        [JsonIgnore]
        public string TargetDisplay
        {
            get
            {
                switch (TargetMode)
                {
                    case TrafficTargetMode.AllTraffic:
                        return "All IPs";
                    case TrafficTargetMode.SpecificIPs:
                        return TargetIPs.Count == 1 ? TargetIPs[0] : $"{TargetIPs.Count} IPs";
                    case TrafficTargetMode.Filter:
                        var meta = FilterRegistry.Get(FilterPreset);
                        return meta.DisplayName;
                    default:
                        return "Unknown";
                }
            }
        }


        [JsonIgnore]
        public string PortsDisplay =>
            Ports == null || Ports.Count == 0 ? "All" : string.Join(", ", Ports);


        [JsonIgnore]
        public string BurstDisplay =>
            BurstEnabled ? $"{BurstOnMs}ms ON / {BurstOffMs}ms OFF" : "Disabled";
    }
}
