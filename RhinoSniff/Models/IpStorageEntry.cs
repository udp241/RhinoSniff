using System;
using Newtonsoft.Json;

namespace RhinoSniff.Models
{


    public class IpStorageEntry
    {
        [JsonProperty("ip")] public string Ip { get; set; } = "";


        [JsonProperty("comment")] public string Comment { get; set; } = "";

        [JsonProperty("createdUtc")] public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    }
}
