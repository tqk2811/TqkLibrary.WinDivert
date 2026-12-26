using System;
using System.Net;
using TqkLibrary.WinDivert.Packet;

namespace TqkLibrary.WinDivert.SecureDns;

/// <summary>
/// Builds the inbound UDP datagram that delivers a DNS answer FROM the server the client asked
/// (source port 53) TO the client's ephemeral port, over IPv4 or IPv6 to match the query.
/// </summary>
public sealed class DnsReplyPacketBuilder
{
    private const ushort DnsPort = 53;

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

        return UdpDatagramBuilder.Build(serverIp, DnsPort, clientIp, clientPort, responseWire);
    }
}
