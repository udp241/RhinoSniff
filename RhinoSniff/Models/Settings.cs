using System.Collections.Generic;
using Newtonsoft.Json;

namespace RhinoSniff.Models
{
    public class Settings
    {
        [JsonProperty("AutoShowPanel")] public bool AutoShowPanel { get; set; } = true;

        [JsonProperty("Background")] public string Background { get; set; } = "None";

        [JsonProperty("ColorType")] public ColorType ColorType { get; set; } = ColorType.Default;

        [JsonProperty("DiscordStatus")] public bool DiscordStatus { get; set; } = true;

        [JsonProperty("Dynamic Remove")] public bool DynamicRemove { get; set; } = true;

        [JsonProperty("EnableLabels")] public bool EnableLabels { get; set; }

        [JsonProperty("Filter")] public FilterPreset Filter { get; set; } = FilterPreset.None;

        [JsonProperty("Geolocate")] public bool Geolocate { get; set; } = true;

        [JsonProperty("HardwareAccel")] public bool HardwareAccel { get; set; } = true;

        [JsonProperty("HexColor")] public string HexColor { get; set; } = "#00897B";

        [JsonProperty("HideInvalidInterfaces")]
        public bool HideInterfaces { get; set; }

        [JsonProperty("InterfaceName")] public string InterfaceName { get; set; }

        [JsonProperty("Labels")] public List<Label> Labels { get; set; } = new();

        [JsonProperty("PacketAnalyser")] public bool PacketAnalyser { get; set; }

        [JsonProperty("Ports", ObjectCreationHandling = ObjectCreationHandling.Replace)]
        public List<ushort> Ports { get; set; } = new();

        [JsonProperty("PortsInverse")] public bool PortsInverse { get; set; }

        [JsonProperty("PortsInitialized")] public bool PortsInitialized { get; set; }

        [JsonProperty("ShowUdpPackets")] public bool ShowUdpPackets { get; set; } = true;

        [JsonProperty("ShowTcpPackets")] public bool ShowTcpPackets { get; set; } = true;

        [JsonProperty("RememberInterface")] public bool RememberInterface { get; set; } = true;

        [JsonProperty("ShowFlags")] public bool ShowFlags { get; set; } = true;

        [JsonProperty("TopMost")] public bool TopMost { get; set; }

        [JsonProperty("SoundAlerts")] public bool SoundAlerts { get; set; }

        [JsonProperty("ConsoleIpFilter")] public string ConsoleIpFilter { get; set; } = "";

        [JsonProperty("CustomFilters")] public List<CustomFilter> CustomFilters { get; set; } = new();

        [JsonProperty("IspFilter")] public string IspFilter { get; set; } = "";

        [JsonProperty("ActiveGameFilters")] public List<FilterPreset> ActiveGameFilters { get; set; } = new();

        [JsonProperty("ShowOtherInfoTab")] public bool ShowOtherInfoTab { get; set; } = true;

        [JsonProperty("AutoRemoveInactive")] public bool AutoRemoveInactive { get; set; }

        [JsonProperty("DarkMode")] public bool DarkMode { get; set; } = true;

        [JsonProperty("SidebarCollapsed")] public bool SidebarCollapsed { get; set; }


        [JsonProperty("FilterActions")]
        public Dictionary<FilterPreset, FilterAction> FilterActions { get; set; } = new();


        [JsonProperty("IspFilters")]
        public List<string> IspFilters { get; set; } = new();

        [JsonProperty("IspFilterBehavior")]
        public IspFilterBehavior IspFilterBehavior { get; set; } = IspFilterBehavior.Hide;


        [JsonProperty("HiddenIsps")]
        public List<string> HiddenIsps { get; set; } = new();


        [JsonProperty("DeviceFilterIps")]
        public List<string> DeviceFilterIps { get; set; } = new();


        [JsonProperty("DisableRemoteNetworkWarning")]
        public bool DisableRemoteNetworkWarning { get; set; }


        [JsonProperty("Hotkeys")]
        public Dictionary<HotkeyAction, HotkeyBinding> Hotkeys { get; set; } = new();


        [JsonProperty("EnableNotifications")]
        public bool EnableNotifications { get; set; } = true;


        [JsonProperty("AutoSaveCapture")]
        public bool AutoSaveCapture { get; set; }


        [JsonProperty("AutoDetectInterfaces")]
        public bool AutoDetectInterfaces { get; set; } = true;


        [JsonProperty("NetworkInspectMode")]
        public bool NetworkInspectMode { get; set; }


        [JsonProperty("MaxPacketsInMemory")]
        public int MaxPacketsInMemory { get; set; } = 10000;


        [JsonProperty("CaptureBufferSizeKb")]
        public int CaptureBufferSizeKb { get; set; } = 1024;


        [JsonProperty("AccentColorHex")]
        public string AccentColorHex { get; set; } = "#00897b";


        [JsonProperty("FontFamily")]
        public string FontFamily { get; set; } = "Gotham";


        [JsonProperty("TrafficRules")]
        public List<TrafficRule> TrafficRules { get; set; } = new();


        [JsonProperty("UserFilters")]
        public List<UserFilter> UserFilters { get; set; } = new();
    }

    public class CustomFilter
    {
        [JsonProperty("Name")] public string Name { get; set; } = "";
        [JsonProperty("MinPort")] public ushort MinPort { get; set; }
        [JsonProperty("MaxPort")] public ushort MaxPort { get; set; }
        [JsonProperty("UdpOnly")] public bool UdpOnly { get; set; } = true;

        public override string ToString() => $"{Name} (UDP {MinPort}-{MaxPort})";
    }
}