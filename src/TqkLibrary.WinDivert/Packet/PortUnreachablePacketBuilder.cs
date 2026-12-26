using System;
using System.Net;
using TqkLibrary.WinDivert.Packet.Enums;
using TqkLibrary.WinDivert.Packet.Models;

namespace TqkLibrary.WinDivert.Packet;

/// <summary>
/// Builds the ICMP "port unreachable" that answers a UDP datagram from the point of view of the
/// process that sent it — what the peer would send if nothing listened on that port.
/// </summary>
/// <remarks>
/// ICMPv4 type 3 code 3 (RFC 792), ICMPv6 type 1 code 4 (RFC 4443). The message travels the other
/// way round (source = the datagram's destination) and quotes the datagram from its IP header on,
/// which is how the receiving stack finds the socket it belongs to: the whole IPv4 header plus 8
/// bytes (the UDP header), or for IPv6 as much of the datagram as fits in the minimum MTU.
/// Checksums are left at zero: the injector has the driver compute them for every packet it sends.
/// </remarks>
public sealed class PortUnreachablePacketBuilder
{
    private const int Ipv4HeaderLength = 20;
    private const int Ipv6HeaderLength = 40;
    private const int IcmpHeaderLength = 8;
    private const int UdpHeaderLength = 8;
    private const int Ipv6MinimumMtu = 1280;
    private const byte HopLimit = 64;

    private const byte Icmpv4DestinationUnreachable = 3;
    private const byte Icmpv4PortUnreachable = 3;
    private const byte Icmpv6DestinationUnreachable = 1;
    private const byte Icmpv6PortUnreachable = 4;

    /// <summary>
    /// The error to inject INBOUND to the process, built from a datagram the process sent.
    /// </summary>
    public byte[] BuildUnreachableTowardsSender(ParsedPacket packet)
    {
        if (packet is null) throw new ArgumentNullException(nameof(packet));
        if (!packet.IsUdp) throw new ArgumentException("A UDP packet is required", nameof(packet));

        // Everything up to the end of the UDP header, extension headers or IPv4 options included.
        int headers = packet.TransportHeaderOffset - packet.IpHeaderOffset + UdpHeaderLength;
        int ipHeaderLength = packet.IsIpv6 ? Ipv6HeaderLength : Ipv4HeaderLength;
        int quoted = packet.IsIpv6
            ? Math.Min(packet.Length - packet.IpHeaderOffset, Ipv6MinimumMtu - ipHeaderLength - IcmpHeaderLength)
            : headers;

        byte[] buffer = new byte[ipHeaderLength + IcmpHeaderLength + quoted];

        // From the peer, to the process.
        if (packet.IsIpv6) WriteIpv6Header(buffer, source: packet.Destination, destination: packet.Source);
        else WriteIpv4Header(buffer, source: packet.Destination, destination: packet.Source);

        // type, code, checksum [2..3] = 0 (the injector fills it), unused [4..7] = 0
        buffer[ipHeaderLength] = packet.IsIpv6 ? Icmpv6DestinationUnreachable : Icmpv4DestinationUnreachable;
        buffer[ipHeaderLength + 1] = packet.IsIpv6 ? Icmpv6PortUnreachable : Icmpv4PortUnreachable;

        Buffer.BlockCopy(packet.Buffer, packet.IpHeaderOffset, buffer, ipHeaderLength + IcmpHeaderLength, quoted);
        return buffer;
    }

    private static void WriteIpv4Header(byte[] buffer, IPAddress source, IPAddress destination)
    {
        buffer[0] = 0x45;                                   // version 4, IHL 5
        WriteUInt16(buffer, 2, (ushort)buffer.Length);      // total length
        // [4..7] identification, flags, fragment offset = 0
        buffer[8] = HopLimit;                               // TTL
        buffer[9] = (byte)IpProtocol.Icmp;
        // [10..11] header checksum = 0 (the injector fills it)
        WriteAddress(buffer, 12, source, 4);
        WriteAddress(buffer, 16, destination, 4);
    }

    private static void WriteIpv6Header(byte[] buffer, IPAddress source, IPAddress destination)
    {
        buffer[0] = 0x60;                                   // version 6, traffic class / flow label 0
        WriteUInt16(buffer, 4, (ushort)(buffer.Length - Ipv6HeaderLength)); // payload length
        buffer[6] = (byte)IpProtocol.IcmpV6;                // next header
        buffer[7] = HopLimit;
        WriteAddress(buffer, 8, source, 16);
        WriteAddress(buffer, 24, destination, 16);
    }

    private static void WriteAddress(byte[] buffer, int at, IPAddress address, int expectedLength)
    {
        byte[] bytes = address.GetAddressBytes();
        if (bytes.Length != expectedLength)
            throw new ArgumentException($"An address of {expectedLength} bytes is required", nameof(address));
        Buffer.BlockCopy(bytes, 0, buffer, at, expectedLength);
    }

    private static void WriteUInt16(byte[] buffer, int at, ushort value)
    {
        buffer[at] = (byte)(value >> 8);
        buffer[at + 1] = (byte)value;
    }
}
