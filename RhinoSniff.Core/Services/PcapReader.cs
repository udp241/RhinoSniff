using System.Buffers.Binary;
using System.Net;
using RhinoSniff.Core.Models;

namespace RhinoSniff.Core.Services;

public static class PcapReader
{
    public static async Task<int> ReadStreamAsync(Stream stream, HashSet<string> localIps, Action<PacketSample> onPacket, CancellationToken ct)
    {
        var globalHeader = new byte[24];
        if (!await ReadExactAsync(stream, globalHeader, ct).ConfigureAwait(false))
            return 0;

        var magic = BinaryPrimitives.ReadUInt32LittleEndian(globalHeader);
        bool swapped;
        bool nanos = false;
        switch (magic)
        {
            case 0xA1B2C3D4: swapped = false; break;
            case 0xD4C3B2A1: swapped = true; break;
            case 0xA1B23C4D: swapped = false; nanos = true; break;
            case 0x4D3CB2A1: swapped = true; nanos = true; break;
            default:
                return 0;
        }

        uint ReadU32(ReadOnlySpan<byte> s) => swapped
            ? BinaryPrimitives.ReadUInt32BigEndian(s)
            : BinaryPrimitives.ReadUInt32LittleEndian(s);

        var linkType = (int)ReadU32(globalHeader.AsSpan(20, 4));
        var pktHeader = new byte[16];
        var pktBuf = new byte[65536];
        var count = 0;

        while (!ct.IsCancellationRequested)
        {
            if (!await ReadExactAsync(stream, pktHeader, ct).ConfigureAwait(false))
                break;

            var tsSec = ReadU32(pktHeader.AsSpan(0, 4));
            var tsFrac = ReadU32(pktHeader.AsSpan(4, 4));
            var inclLen = (int)ReadU32(pktHeader.AsSpan(8, 4));
            var origLen = (int)ReadU32(pktHeader.AsSpan(12, 4));
            if (inclLen <= 0 || inclLen > 1048576)
                break;

            if (pktBuf.Length < inclLen) pktBuf = new byte[inclLen];
            if (!await ReadExactAsync(stream, pktBuf.AsMemory(0, inclLen), ct).ConfigureAwait(false))
                break;

            var ts = DateTimeOffset.FromUnixTimeSeconds(tsSec).UtcDateTime
                .AddTicks(nanos ? tsFrac / 100 : tsFrac * 10);

            var rawCopy = new byte[inclLen];
            Buffer.BlockCopy(pktBuf, 0, rawCopy, 0, inclLen);
            var sample = ParseFrame(rawCopy, linkType, origLen, ts, localIps, true);
            if (sample != null)
            {
                count++;
                onPacket(sample);
            }
        }

        return count;
    }

    public static PacketSample? ParseFrame(byte[] frame, int linkType, int origLen, DateTime timestamp, HashSet<string> localIps, bool keepRaw)
    {
        var sample = ParseFrame(frame.AsSpan(), linkType, origLen, timestamp, localIps);
        if (sample == null || !keepRaw) return sample;
        return new PacketSample
        {
            Timestamp = sample.Timestamp,
            SourceIp = sample.SourceIp,
            DestIp = sample.DestIp,
            SourcePort = sample.SourcePort,
            DestPort = sample.DestPort,
            Protocol = sample.Protocol,
            Length = sample.Length,
            PayloadLength = sample.PayloadLength,
            Payload = sample.Payload,
            RawFrame = frame,
            LinkType = linkType,
            IsOutbound = sample.IsOutbound
        };
    }

    public static PacketSample? ParseFrame(ReadOnlySpan<byte> frame, int linkType, int origLen, DateTime timestamp, HashSet<string> localIps)
    {
        int offset;
        ushort etherType;

        switch (linkType)
        {
            case 1:
                if (frame.Length < 14) return null;
                etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(12, 2));
                offset = 14;
                if (etherType == 0x8100 && frame.Length >= 18)
                {
                    etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(16, 2));
                    offset = 18;
                }
                break;
            case 113:
                if (frame.Length < 16) return null;
                etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(14, 2));
                offset = 16;
                break;
            case 276:
                if (frame.Length < 20) return null;
                etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(0, 2));
                offset = 20;
                break;
            case 101:
                if (frame.Length < 1) return null;
                var v = frame[0] >> 4;
                etherType = v == 6 ? (ushort)0x86DD : (ushort)0x0800;
                offset = 0;
                break;
            case 0:
                if (frame.Length < 4) return null;
                var fam = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(0, 4));
                etherType = fam == 2 ? (ushort)0x0800 : (ushort)0x86DD;
                offset = 4;
                break;
            default:
                return null;
        }

        if (offset >= frame.Length) return null;
        var l3 = frame[offset..];

        IPAddress srcIp, dstIp;
        byte proto;
        ReadOnlySpan<byte> l4;

        if (etherType == 0x0800 && l3.Length >= 20)
        {
            var ihl = (l3[0] & 0x0F) * 4;
            if (ihl < 20 || l3.Length < ihl) return null;
            proto = l3[9];
            srcIp = new IPAddress(l3.Slice(12, 4));
            dstIp = new IPAddress(l3.Slice(16, 4));
            l4 = l3[ihl..];
        }
        else if (etherType == 0x86DD && l3.Length >= 40)
        {
            proto = l3[6];
            srcIp = new IPAddress(l3.Slice(8, 16));
            dstIp = new IPAddress(l3.Slice(24, 16));
            l4 = l3[40..];
        }
        else
        {
            return null;
        }

        ushort srcPort = 0, dstPort = 0;
        string protoName;
        byte[]? payload = null;
        int payloadLen = 0;

        if (proto == 6 && l4.Length >= 20)
        {
            protoName = "TCP";
            srcPort = BinaryPrimitives.ReadUInt16BigEndian(l4.Slice(0, 2));
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(l4.Slice(2, 2));
            var hdrLen = ((l4[12] >> 4) & 0x0F) * 4;
            if (hdrLen >= 20 && hdrLen < l4.Length)
            {
                payloadLen = l4.Length - hdrLen;
                if (payloadLen > 0)
                    payload = l4.Slice(hdrLen, Math.Min(payloadLen, 128)).ToArray();
            }
        }
        else if (proto == 17 && l4.Length >= 8)
        {
            protoName = "UDP";
            srcPort = BinaryPrimitives.ReadUInt16BigEndian(l4.Slice(0, 2));
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(l4.Slice(2, 2));
            payloadLen = Math.Max(0, l4.Length - 8);
            if (payloadLen > 0)
                payload = l4.Slice(8, Math.Min(payloadLen, 128)).ToArray();
        }
        else
        {
            return null;
        }

        var isOut = localIps.Contains(srcIp.ToString());
        return new PacketSample
        {
            Timestamp = timestamp,
            SourceIp = srcIp,
            DestIp = dstIp,
            SourcePort = srcPort,
            DestPort = dstPort,
            Protocol = protoName,
            Length = origLen > 0 ? origLen : frame.Length,
            PayloadLength = payloadLen,
            Payload = payload,
            IsOutbound = isOut
        };
    }

    public static void WritePcap(string filePath, IEnumerable<(DateTime Timestamp, int LinkType, byte[] Raw)> frames)
    {
        var list = frames.ToList();
        var linkType = list.Count > 0 ? (uint)list[0].LinkType : 1u;
        using var fs = File.Create(filePath);
        Span<byte> hdr = stackalloc byte[24];
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[0..4], 0xA1B2C3D4);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr[4..6], 2);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr[6..8], 4);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[8..12], 0);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[12..16], 0);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[16..20], 65535);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[20..24], linkType);
        fs.Write(hdr);

        Span<byte> ph = stackalloc byte[16];
        foreach (var (ts, lt, raw) in list)
        {
            if (raw.Length == 0 || (uint)lt != linkType) continue;
            var epoch = new DateTimeOffset(ts.Kind == DateTimeKind.Utc ? ts : ts.ToUniversalTime());
            var sec = (uint)Math.Max(0, epoch.ToUnixTimeSeconds());
            var usec = (uint)((epoch.Ticks % TimeSpan.TicksPerSecond) / 10);
            BinaryPrimitives.WriteUInt32LittleEndian(ph[0..4], sec);
            BinaryPrimitives.WriteUInt32LittleEndian(ph[4..8], usec);
            BinaryPrimitives.WriteUInt32LittleEndian(ph[8..12], (uint)raw.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(ph[12..16], (uint)raw.Length);
            fs.Write(ph);
            fs.Write(raw);
        }
    }

    private static async Task<bool> ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer[read..], ct).ConfigureAwait(false);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }
}
