using System;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TqkLibrary.WinDivert.Packet.Enums;

namespace TqkLibrary.WinDivert.Packet;

/// <summary>
/// Writes the IP header at the start of a packet built from scratch: IPv4 without options or the
/// fixed IPv6 header, whichever family the addresses are.
/// </summary>
/// <remarks>
/// The one place that lays these bytes out, for every builder of an injected packet. The IPv4
/// header checksum is left at zero: the injector has the driver compute it for every packet it sends.
/// </remarks>
public static class IpHeaderWriter
{
    public const int Ipv4HeaderLength = 20;
    public const int Ipv6HeaderLength = 40;

    private const byte HopLimit = 64;

    /// <summary>How many bytes <see cref="Write"/> fills for this family.</summary>
    public static int GetLength(bool isIpv6) => isIpv6 ? Ipv6HeaderLength : Ipv4HeaderLength;

    /// <summary>
    /// Fills the header of <paramref name="packet"/>, a zeroed array holding exactly one packet:
    /// its length is what the header's length field is taken from.
    /// </summary>
    public static void Write(byte[] packet, IPAddress source, IPAddress destination, IpProtocol protocol)
    {
        if (packet is null) throw new ArgumentNullException(nameof(packet));
        if (source is null) throw new ArgumentNullException(nameof(source));
        if (destination is null) throw new ArgumentNullException(nameof(destination));
        if (source.AddressFamily != destination.AddressFamily)
            throw new ArgumentException("source and destination must be of the same family", nameof(destination));

        if (source.AddressFamily == AddressFamily.InterNetworkV6)
        {
            packet[0] = 0x60;                       // version 6, traffic class / flow label 0
            WriteLength(packet, 4, packet.Length - Ipv6HeaderLength); // everything after this header
            packet[6] = (byte)protocol;             // next header
            packet[7] = HopLimit;
            WriteAddress(packet, 8, source);
            WriteAddress(packet, 24, destination);
            return;
        }

        packet[0] = 0x45;                           // version 4, IHL 5
        WriteLength(packet, 2, packet.Length);      // total length
        // [4..7] identification, flags, fragment offset = 0
        packet[8] = HopLimit;                       // TTL
        packet[9] = (byte)protocol;
        // [10..11] header checksum = 0 (the injector fills it)
        WriteAddress(packet, 12, source);
        WriteAddress(packet, 16, destination);
    }

    private static void WriteLength(byte[] packet, int at, int length)
        => BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(at), (ushort)length);

    private static void WriteAddress(byte[] packet, int at, IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        Buffer.BlockCopy(bytes, 0, packet, at, bytes.Length);
    }
}
