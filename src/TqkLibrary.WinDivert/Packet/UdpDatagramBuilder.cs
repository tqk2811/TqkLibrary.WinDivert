using System;
using System.Net;
using System.Net.Sockets;
using TqkLibrary.WinDivert.Packet.Enums;

namespace TqkLibrary.WinDivert.Packet;

/// <summary>Builds a whole UDP datagram, IP header included, for injection. IPv4 or IPv6 to match the addresses.</summary>
/// <remarks>
/// The injector recomputes every checksum before sending, so the IPv4 checksums are left zero.
/// The IPv6 UDP checksum is filled in anyway: unlike IPv4 it is mandatory there (RFC 8200 §8.1),
/// and a datagram that is valid on its own does not depend on the injector to be deliverable.
/// </remarks>
public static class UdpDatagramBuilder
{
    private const int UdpHeaderLength = 8;

    public static byte[] Build(IPAddress source, ushort sourcePort, IPAddress destination, ushort destinationPort, byte[] payload)
    {
        if (source is null) throw new ArgumentNullException(nameof(source));
        if (destination is null) throw new ArgumentNullException(nameof(destination));
        if (payload is null) throw new ArgumentNullException(nameof(payload));

        bool isIpv6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        int udp = IpHeaderWriter.GetLength(isIpv6);
        int udpLength = UdpHeaderLength + payload.Length;
        byte[] packet = new byte[udp + udpLength];
        IpHeaderWriter.Write(packet, source, destination, IpProtocol.Udp);

        packet[udp + 0] = (byte)(sourcePort >> 8);
        packet[udp + 1] = (byte)sourcePort;
        packet[udp + 2] = (byte)(destinationPort >> 8);
        packet[udp + 3] = (byte)destinationPort;
        packet[udp + 4] = (byte)(udpLength >> 8);
        packet[udp + 5] = (byte)udpLength;
        Buffer.BlockCopy(payload, 0, packet, udp + UdpHeaderLength, payload.Length);

        if (isIpv6)
        {
            ushort checksum = Ipv6Checksum(packet, udp, udpLength);
            packet[udp + 6] = (byte)(checksum >> 8);
            packet[udp + 7] = (byte)checksum;
        }
        return packet;
    }

    // One's-complement sum over the IPv6 pseudo-header (source, destination, upper-layer length,
    // next header) and the UDP header + payload, with the checksum field taken as zero. A result
    // of zero is sent as 0xFFFF: zero means "no checksum", which IPv6 forbids.
    private static ushort Ipv6Checksum(byte[] packet, int udpOffset, int udpLength)
    {
        ulong sum = 0;
        sum += SumWords(packet, 8, 32);           // source + destination addresses
        sum += (uint)udpLength;                   // upper-layer packet length
        sum += (byte)IpProtocol.Udp;              // next header
        sum += SumWords(packet, udpOffset, udpLength);

        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        ushort result = (ushort)~sum;
        return result == 0 ? (ushort)0xFFFF : result;
    }

    private static ulong SumWords(byte[] b, int offset, int length)
    {
        ulong sum = 0;
        int end = offset + length;
        int i = offset;
        for (; i + 1 < end; i += 2) sum += (uint)((b[i] << 8) | b[i + 1]);
        if (i < end) sum += (uint)(b[i] << 8);  // odd trailing byte, padded with zero
        return sum;
    }
}
