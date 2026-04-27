using System;
using System.Collections.Generic;
using Newtonsoft.Json;

namespace RhinoSniff.Models
{


    public enum UserFilterSource
    {
        Local,
        Cloud
    }


    public enum UserFilterConnectionType
    {
        None,
        Matchmaking,
        Party,
        Session
    }


    public class UserFilter
    {
        [JsonProperty("Id")]
        public Guid Id { get; set; } = Guid.NewGuid();

        [JsonProperty("Source")]
        public UserFilterSource Source { get; set; } = UserFilterSource.Local;

        [JsonProperty("Name")]
        public string Name { get; set; } = "";

        [JsonProperty("Description")]
        public string Description { get; set; } = "";

        [JsonProperty("Author")]
        public string Author { get; set; } = "rhino241";

        [JsonProperty("Action")]
        public FilterAction Action { get; set; } = FilterAction.Highlight;

        [JsonProperty("Protocol")]
        public FilterProtocol Protocol { get; set; } = FilterProtocol.Udp;

        [JsonProperty("ConnectionType")]
        public UserFilterConnectionType ConnectionType { get; set; } = UserFilterConnectionType.None;


        [JsonProperty("IsActive")]
        public bool IsActive { get; set; }


        [JsonProperty("IpCidrs")]
        public List<string> IpCidrs { get; set; } = new();


        [JsonProperty("Countries")]
        public List<string> Countries { get; set; } = new();


        [JsonProperty("Isps")]
        public List<string> Isps { get; set; } = new();


        [JsonProperty("BytesPatternsHex")]
        public List<string> BytesPatternsHex { get; set; } = new();


        [JsonProperty("PortStart")]
        public int PortStart { get; set; } = 0;

        [JsonProperty("PortEnd")]
        public int PortEnd { get; set; } = 65535;


        [JsonProperty("LenMin")]
        public int LenMin { get; set; } = 0;

        [JsonProperty("LenMax")]
        public int LenMax { get; set; } = 65535;


        [JsonProperty("GameName")]
        public string GameName { get; set; } = "";


        [JsonProperty("IgdbId")]
        public int? IgdbId { get; set; }


        [JsonProperty("CoverUrl")]
        public string CoverUrl { get; set; } = "";


        [JsonProperty("TitleIds")]
        public List<string> TitleIds { get; set; } = new();


        [JsonProperty("Platforms")]
        public List<FilterPlatform> Platforms { get; set; } = new();


        [JsonProperty("ShareWithCommunity")]
        public bool ShareWithCommunity { get; set; }


        [JsonProperty("CreatedAt")]
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    }
}
