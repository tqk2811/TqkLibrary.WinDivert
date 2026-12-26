using System;
using System.Linq;
using System.Net;
using TqkLibrary.WinDivert.Packet;
using TqkLibrary.WinDivert.Packet.Models;
using Xunit;

namespace TqkLibrary.WinDivert.Tests;

public class QuicVersionNegotiationBuilderTests
{
    internal static readonly byte[] Initial = new byte[]
    {
        0xC3, 0, 0, 0, 1,                   // long header, version 1
        8, 1, 2, 3, 4, 5, 6, 7, 8,          // destination connection id
        3, 0xA, 0xB, 0xC,                   // source connection id
        0, 0x44, 0x9E, 0x55, 0x55,          // the rest is encrypted and not looked at
    };

    [Theory]
    [InlineData("192.168.1.20", "93.184.216.34")]
    [InlineData("2001:db8::20", "2001:db8::1")]
    public void AHandshakeIsAnsweredWithItsIdsSwappedAndNoUsableVersion(string client, string server)
    {
        ParsedPacket answer = Parse(QuicVersionNegotiationBuilder.TryBuildTowardsSender(Datagram(client, server, Initial))!);

        Assert.Equal(IPAddress.Parse(server), answer.Source);
        Assert.Equal(443, answer.SourcePort);
        Assert.Equal(IPAddress.Parse(client), answer.Destination);
        Assert.Equal(51000, answer.DestinationPort);
        byte[] quic = answer.Buffer.Skip(answer.Udp.PayloadOffset).ToArray();
        Assert.Equal(new byte[]
        {
            0xC0, 0, 0, 0, 0,
            3, 0xA, 0xB, 0xC,
            8, 1, 2, 3, 4, 5, 6, 7, 8,
            0x1A, 0x2A, 0x3A, 0x4A,
        }, quic);
    }

    [Fact]
    public void AnythingButAHandshakeGetsNoAnswer()
    {
        byte[] shortHeader = Initial.ToArray();
        shortHeader[0] = 0x43;
        byte[] negotiation = Initial.ToArray();
        negotiation[4] = 0;
        byte[] idPastTheEnd = Initial.ToArray();
        idPastTheEnd[14] = 200;

        foreach (byte[] payload in new[] { shortHeader, negotiation, idPastTheEnd, Array.Empty<byte>() })
            Assert.Null(QuicVersionNegotiationBuilder.TryBuildTowardsSender(Datagram("192.168.1.20", "93.184.216.34", payload)));
        for (int length = 0; length < 18; length++)
            Assert.Null(QuicVersionNegotiationBuilder.TryBuildTowardsSender(Datagram("192.168.1.20", "93.184.216.34", Initial[..length])));
    }

    internal static ParsedPacket Datagram(string client, string server, byte[] payload)
        => Parse(UdpDatagramBuilder.Build(IPAddress.Parse(client), 51000, IPAddress.Parse(server), 443, payload));

    private static ParsedPacket Parse(byte[] packet) => PacketParser.Default.TryParse(packet, packet.Length)!;
}
