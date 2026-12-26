using System;
using TqkLibrary.WinDivert.Packet.Models;

namespace TqkLibrary.WinDivert.Packet;

/// <summary>
/// Builds the QUIC Version Negotiation packet that turns a client's first flight away: it offers
/// only a version nobody speaks, and a client that finds no version it supports must give the
/// connection up at once (RFC 9000 §6.2). A browser then goes to TCP without waiting for a timeout.
/// </summary>
/// <remarks>
/// It works from the version-independent part of the header alone (RFC 8999), needs no keys, and
/// reaches the client as an ordinary datagram from the server, where an ICMP error is up to the
/// receiving stack to pass on. Once a client has processed any other packet from the server it
/// ignores Version Negotiation, so this only answers a connection whose datagrams never left.
/// </remarks>
public static class QuicVersionNegotiationBuilder
{
    // Of the 0x?a?a?a?a pattern reserved for exercising version negotiation; never a real version.
    private const uint ReservedVersion = 0x1A2A3A4A;
    private const int VersionLength = 4;

    /// <summary>
    /// The datagram to inject INBOUND to the process, or null when <paramref name="packet"/> is not
    /// a QUIC long-header packet: a session already past its handshake, or something else on the port.
    /// </summary>
    public static byte[]? TryBuildTowardsSender(ParsedPacket packet)
    {
        if (packet is null) throw new ArgumentNullException(nameof(packet));
        if (!packet.IsUdp) return null;

        // first byte, version (4), DCID length + DCID, SCID length + SCID
        ReadOnlySpan<byte> quic = packet.Buffer.AsSpan(packet.Udp.PayloadOffset, packet.PayloadLength);
        if (quic.Length < 7 || (quic[0] & 0x80) == 0) return null;
        // Version 0 is itself Version Negotiation, which must never be answered.
        if ((quic[1] | quic[2] | quic[3] | quic[4]) == 0) return null;

        int destinationIdLength = quic[5];
        int sourceIdAt = 6 + destinationIdLength;
        if (sourceIdAt >= quic.Length) return null;
        int sourceIdLength = quic[sourceIdAt];
        if (sourceIdAt + 1 + sourceIdLength > quic.Length) return null;

        // The two connection IDs travel back swapped; that is how the client knows its own attempt.
        byte[] answer = new byte[5 + 1 + sourceIdLength + 1 + destinationIdLength + VersionLength];
        answer[0] = 0xC0;
        // [1..4] version = 0: Version Negotiation
        int at = 5;
        answer[at++] = (byte)sourceIdLength;
        quic.Slice(sourceIdAt + 1, sourceIdLength).CopyTo(answer.AsSpan(at));
        at += sourceIdLength;
        answer[at++] = (byte)destinationIdLength;
        quic.Slice(6, destinationIdLength).CopyTo(answer.AsSpan(at));
        at += destinationIdLength;
        answer[at] = unchecked((byte)(ReservedVersion >> 24));
        answer[at + 1] = unchecked((byte)(ReservedVersion >> 16));
        answer[at + 2] = unchecked((byte)(ReservedVersion >> 8));
        answer[at + 3] = unchecked((byte)ReservedVersion);

        return UdpDatagramBuilder.Build(
            packet.Destination, packet.DestinationPort, packet.Source, packet.SourcePort, answer);
    }
}
