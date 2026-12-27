using System.Text;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Core.Services;

public static class CsvExporter
{
    public static void Export(string filePath, IEnumerable<CaptureRow> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine("IP Address,Ports,Country,City,Region,ISP,Protocol,Packets,Data In,Data Out,Last Seen,Label");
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
              .AppendLine(Csv(r.Label));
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
