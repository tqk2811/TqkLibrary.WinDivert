using System;
using System.Net;
using TqkLibrary.WinDivert.Packet;
using TqkLibrary.WinDivert.Packet.Enums;
using TqkLibrary.WinDivert.Packet.Models;
using Xunit;

namespace TqkLibrary.WinDivert.Tests;

public class PortUnreachablePacketBuilderTests
{
    private const ushort SourcePort = 51000;
    private const ushort DestinationPort = 443;

    [Fact]
    public void Ipv4QuotesTheHeaderAndTheFirstEightBytes()
    {
        IPAddress source = IPAddress.Parse("192.168.1.20");
        IPAddress destination = IPAddress.Parse("93.184.216.34");
        // IHL 6: four bytes of options must be quoted too.
        byte[] datagram = new byte[24 + 8 + 100];
        datagram[0] = 0x46;
        datagram[3] = (byte)datagram.Length;
        datagram[8] = 64;
        datagram[9] = 17;
        source.GetAddressBytes().CopyTo(datagram, 12);
        destination.GetAddressBytes().CopyTo(datagram, 16);
        WriteUdpHeader(datagram, 24, datagram.Length - 24);

        byte[] error = Build(datagram);

        Assert.Equal(20 + 8 + 24 + 8, error.Length);
        Assert.Equal(error.Length, (error[2] << 8) | error[3]);
        ParsedPacket parsed = PacketParser.Default.TryParse(error, error.Length)!;
        Assert.Equal(IpProtocol.Icmp, parsed.Protocol);
        Assert.Equal(destination, parsed.Source);
        Assert.Equal(source, parsed.Destination);
        Assert.Equal(3, error[20]);
        Assert.Equal(3, error[21]);
        Assert.Equal(datagram[..32], error[28..]);
        Assert.Equal(SourcePort, (error[52] << 8) | error[53]);
        Assert.Equal(DestinationPort, (error[54] << 8) | error[55]);
    }

    [Theory]
    [InlineData(100, 40 + 8 + 100)]
    [InlineData(2000, 1232)]
    public void Ipv6QuotesAsMuchAsTheMinimumMtuAllows(int payload, int quoted)
    {
        IPAddress source = IPAddress.Parse("2001:db8::20");
        IPAddress destination = IPAddress.Parse("2606:4700::1");
        byte[] datagram = new byte[40 + 8 + payload];
        datagram[0] = 0x60;
        datagram[4] = (byte)((8 + payload) >> 8);
        datagram[5] = (byte)(8 + payload);
        datagram[6] = 17;
        datagram[7] = 64;
        source.GetAddressBytes().CopyTo(datagram, 8);
        destination.GetAddressBytes().CopyTo(datagram, 24);
        WriteUdpHeader(datagram, 40, 8 + payload);
        datagram[48] = 0xAB;

        byte[] error = Build(datagram);

        Assert.Equal(48 + quoted, error.Length);
        Assert.True(error.Length <= 1280);
        Assert.Equal(8 + quoted, (error[4] << 8) | error[5]);
        ParsedPacket parsed = PacketParser.Default.TryParse(error, error.Length)!;
        Assert.Equal(IpProtocol.IcmpV6, parsed.Protocol);
        Assert.Equal(destination, parsed.Source);
        Assert.Equal(source, parsed.Destination);
        Assert.Equal(1, error[40]);
        Assert.Equal(4, error[41]);
        Assert.Equal(datagram[..quoted], error[48..]);
    }

    [Fact]
    public void ANonUdpPacketIsRefused()
    {
        byte[] tcp = new byte[40];
        tcp[0] = 0x45;
        tcp[3] = 40;
        tcp[9] = 6;

        Assert.Throws<ArgumentException>(() => Build(tcp));
    }

    // Parsed out of a longer buffer, as on the pump: nothing past the packet may be quoted.
    private static byte[] Build(byte[] packet)
    {
        byte[] buffer = new byte[65535];
        Array.Fill(buffer, (byte)0xEE);
        packet.CopyTo(buffer, 0);
        return new PortUnreachablePacketBuilder()
            .BuildUnreachableTowardsSender(PacketParser.Default.TryParse(buffer, packet.Length)!);
    }

    private static void WriteUdpHeader(byte[] packet, int at, int length)
    {
        packet[at] = SourcePort >> 8;
        packet[at + 1] = SourcePort & 0xFF;
        packet[at + 2] = DestinationPort >> 8;
        packet[at + 3] = DestinationPort & 0xFF;
        packet[at + 4] = (byte)(length >> 8);
        packet[at + 5] = (byte)length;
    }
}
