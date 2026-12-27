using System.Text;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Core.Services;

public static class CsvExporter
{
    public static void Export(string filePath, IEnumerable<CaptureRow> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine("IP Address,Ports,Country,City,Region,ISP,Protocol,Packets,Data In,Data Out,Last Seen,Packet Type,Label");
        foreach (var r in rows)
        {
            sb.Append(Csv(r.IpAddress)).Append(',')
              .Append(Csv(r.PortsText)).Append(',')
              .Append(Csv(r.Country)).Append(',')
              .Append(Csv(r.City)).Append(',')
              .Append(Csv(r.Region)).Append(',')
              .Append(Csv(r.Isp)).Append(',')
              .Append(Csv(r.Protocol)).Append(',')
              .Append(r.Packets).Append(',')
              .Append(Csv(r.DataInText)).Append(',')
              .Append(Csv(r.DataOutText)).Append(',')
              .Append(Csv(r.LastSeenText)).Append(',')
              .Append(Csv(r.PacketType)).Append(',')
              .AppendLine(Csv(r.Label));
        }
        File.WriteAllText(filePath, sb.ToString(), Encoding.UTF8);
    }

    public static void ExportTxt(string filePath, IEnumerable<CaptureRow> rows)
    {
        var sb = new StringBuilder();
        foreach (var r in rows)
        {
            sb.AppendLine($"{r.IpAddress} | Ports: {r.PortsText} | {r.Country} {r.City} {r.Region} | ISP: {r.Isp} | {r.Protocol} | {r.Packets} pkts | In: {r.DataInText} Out: {r.DataOutText} | Type: {r.PacketType} | Label: {r.Label}");
        }
        File.WriteAllText(filePath, sb.ToString(), Encoding.UTF8);
    }

    public static void ExportWhois(string filePath, IEnumerable<CaptureRow> rows, GeoIpService geo)
    {
        var sb = new StringBuilder();
        sb.AppendLine("RhinoSniff WHOIS / GeoIP Export");
        sb.AppendLine($"Generated: {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine(new string('=', 60));
        foreach (var r in rows)
        {
            var g = geo.TryGetCached(r.IpAddress);
            sb.AppendLine($"IP: {r.IpAddress} ({r.Protocol}, {r.Packets} pkts, Ports: {r.PortsText})");
            if (g != null)
            {
                sb.AppendLine($"  Location: {g.City}, {g.Region}, {g.Country} ({g.CountryCode}) {g.Zip}");
                sb.AppendLine($"  Coords:   {g.Latitude}, {g.Longitude} | TZ: {g.Timezone}");
                sb.AppendLine($"  ISP/Org:  {g.Isp} / {g.Organization}");
                sb.AppendLine($"  ASN:      {g.Asn} | Host: {g.Hostname}");
                sb.AppendLine($"  Flags:    Proxy={g.IsProxy} Hosting={g.IsHosting} Mobile={g.IsHotspot}");
            }
            else
            {
                sb.AppendLine($"  Location: {r.City}, {r.Region}, {r.Country}");
                sb.AppendLine($"  ISP:      {r.Isp}");
            }
            if (!string.IsNullOrWhiteSpace(r.Label)) sb.AppendLine($"  Label:    {r.Label}");
            sb.AppendLine();
        }
        File.WriteAllText(filePath, sb.ToString(), Encoding.UTF8);
    }

    private static string Csv(string? v)
    {
        v ??= "";
        if (v.Contains('"') || v.Contains(',') || v.Contains('\n'))
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        return v;
    }
}
