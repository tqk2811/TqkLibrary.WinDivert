using System;
using System.Buffers.Binary;
using TqkLibrary.WinDivert.Packet.Enums;
using TqkLibrary.WinDivert.Packet.Models;

namespace TqkLibrary.WinDivert.Packet;

/// <summary>
/// Builds the TCP reset that ends a connection from the point of view of the process that just
/// sent a packet on it — the reply the peer would send if it had forgotten the connection.
/// </summary>
/// <remarks>
/// Given a packet the process sent, the reset travels the other way: addresses and ports swapped,
/// and its sequence number set to the acknowledgment number the process just sent, which is
/// exactly the next byte the process expects from the peer. A reset carrying that number is the
/// one a TCP stack accepts on the spot; RFC 5961 §3.2 answers any other in-window value with a
/// challenge ACK and keeps the connection. Checksums are left at zero: the injector is where the
/// driver computes them for every packet it sends, this one included.
///
/// A packet without the ACK flag — a bare SYN — carries no acknowledgment number, and the reset
/// built from it has sequence number zero. Such a flow has not escaped anything: it is being
/// captured from that very SYN, so nothing builds a reset for it.
/// </remarks>
public sealed class TcpResetPacketBuilder
{
    private const int TcpHeaderLength = 20;

    private const byte FlagFin = 0x01;
    private const byte FlagSyn = 0x02;
    private const byte FlagRst = 0x04;
    private const byte FlagAck = 0x10;

    /// <summary>
    /// The reset to inject INBOUND to the process, built from a packet the process sent.
    /// </summary>
    public byte[] BuildResetTowardsSender(ParsedPacket packet)
    {
        if (packet is null) throw new ArgumentNullException(nameof(packet));
        if (!packet.IsTcp) throw new ArgumentException("A TCP packet is required", nameof(packet));

        TcpHeaderView tcp = packet.Tcp;
        int ipHeaderLength = IpHeaderWriter.GetLength(packet.IsIpv6);
        byte[] buffer = new byte[ipHeaderLength + TcpHeaderLength];

        // From the peer, to the process.
        IpHeaderWriter.Write(buffer, source: packet.Destination, destination: packet.Source, IpProtocol.Tcp);

        // What the peer would acknowledge: everything the process has sent so far, a SYN or a FIN
        // each taking one byte of sequence space.
        uint acknowledges = tcp.SequenceNumber
            + (uint)packet.PayloadLength
            + (uint)((tcp.Flags & FlagSyn) != 0 ? 1 : 0)
            + (uint)((tcp.Flags & FlagFin) != 0 ? 1 : 0);

        int t = ipHeaderLength;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(t + 0), packet.DestinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(t + 2), packet.SourcePort);
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(t + 4), tcp.AcknowledgmentNumber);   // sequence = the byte it expects next
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(t + 8), acknowledges);
        buffer[t + 12] = (byte)((TcpHeaderLength / 4) << 4);    // data offset, no options
        buffer[t + 13] = FlagRst | FlagAck;
        // window [14..15] = 0, checksum [16..17] = 0 (the injector fills it), urgent [18..19] = 0
        return buffer;
    }
}
