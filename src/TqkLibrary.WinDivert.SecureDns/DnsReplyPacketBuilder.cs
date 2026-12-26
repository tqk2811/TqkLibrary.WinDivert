using System;
using System.Net;
using System.Net.Sockets;
using TqkLibrary.WinDivert.Packet;
using TqkLibrary.WinDivert.Packet.Enums;

namespace TqkLibrary.WinDivert.SecureDns;

/// <summary>
/// Builds the inbound UDP datagram that delivers a DNS answer FROM the server the client asked
/// (source port 53) TO the client's ephemeral port, over IPv4 or IPv6 to match the query.
/// </summary>
/// <remarks>
/// The injector recomputes every checksum before sending, so the IPv4 checksums are left zero.
/// The IPv6 UDP checksum is filled in anyway: unlike IPv4 it is mandatory there (RFC 8200 §8.1),
/// and a datagram that is valid on its own does not depend on the injector to be deliverable.
/// </remarks>
public sealed class DnsReplyPacketBuilder
{
    private const ushort DnsPort = 53;
    private const int UdpHeaderLength = 8;

    /// <summary>
    /// Returns the reply datagram. <paramref name="serverIp"/> and <paramref name="clientIp"/>
    /// must be of the same family; that family decides the IP version of the packet.
    /// </summary>
    public byte[] Build(IPAddress serverIp, IPAddress clientIp, ushort clientPort, byte[] responseWire)
    {
        if (serverIp is null) throw new ArgumentNullException(nameof(serverIp));
        if (clientIp is null) throw new ArgumentNullException(nameof(clientIp));
        if (responseWire is null) throw new ArgumentNullException(nameof(responseWire));
        if (serverIp.AddressFamily != clientIp.AddressFamily)
            throw new ArgumentException("server and client addresses must be of the same family", nameof(clientIp));

        return serverIp.AddressFamily == AddressFamily.InterNetworkV6
            ? BuildIpv6(serverIp, clientIp, clientPort, responseWire)
            : BuildIpv4(serverIp, clientIp, clientPort, responseWire);
    }

    private static byte[] BuildIpv4(IPAddress serverIp, IPAddress clientIp, ushort clientPort, byte[] responseWire)
    {
        byte[] buf = new byte[IpHeaderWriter.Ipv4HeaderLength + UdpHeaderLength + responseWire.Length];
        IpHeaderWriter.Write(buf, source: serverIp, destination: clientIp, IpProtocol.Udp);

        // UDP checksum = 0 here, which IPv4 allows; the injector fills it anyway.
        WriteUdp(buf, IpHeaderWriter.Ipv4HeaderLength, clientPort, responseWire);
        return buf;
    }

    private static byte[] BuildIpv6(IPAddress serverIp, IPAddress clientIp, ushort clientPort, byte[] responseWire)
    {
        int udpLen = UdpHeaderLength + responseWire.Length;
        byte[] buf = new byte[IpHeaderWriter.Ipv6HeaderLength + udpLen];
        IpHeaderWriter.Write(buf, source: serverIp, destination: clientIp, IpProtocol.Udp);

        WriteUdp(buf, IpHeaderWriter.Ipv6HeaderLength, clientPort, responseWire);

        ushort checksum = Ipv6UdpChecksum(buf, IpHeaderWriter.Ipv6HeaderLength, udpLen);
        buf[IpHeaderWriter.Ipv6HeaderLength + 6] = (byte)(checksum >> 8);
        buf[IpHeaderWriter.Ipv6HeaderLength + 7] = (byte)checksum;
        return buf;
    }

    private static void WriteUdp(byte[] buf, int udp, ushort clientPort, byte[] responseWire)
    {
        int udpLen = UdpHeaderLength + responseWire.Length;
        buf[udp + 0] = (byte)(DnsPort >> 8);     // source port = 53
        buf[udp + 1] = (byte)DnsPort;
        buf[udp + 2] = (byte)(clientPort >> 8);  // destination port = client ephemeral
        buf[udp + 3] = (byte)clientPort;
        buf[udp + 4] = (byte)(udpLen >> 8);      // UDP Length
        buf[udp + 5] = (byte)udpLen;
        // [udp+6..7] checksum, see the callers
        Buffer.BlockCopy(responseWire, 0, buf, udp + UdpHeaderLength, responseWire.Length);
    }

    // One's-complement sum over the IPv6 pseudo-header (source, destination, upper-layer length,
    // next header) and the UDP header + payload, with the checksum field taken as zero. A result
    // of zero is sent as 0xFFFF: zero means "no checksum", which IPv6 forbids.
    private static ushort Ipv6UdpChecksum(byte[] packet, int udpOffset, int udpLen)
    {
        ulong sum = 0;
        sum += SumWords(packet, 8, 32);           // source + destination addresses
        sum += (uint)udpLen;                      // upper-layer packet length
        sum += (byte)IpProtocol.Udp;              // next header
        sum += SumWords(packet, udpOffset, udpLen);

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
