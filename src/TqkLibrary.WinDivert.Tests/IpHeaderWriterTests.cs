using System;
using System.Net;
using TqkLibrary.WinDivert.Packet;
using TqkLibrary.WinDivert.Packet.Enums;
using Xunit;

namespace TqkLibrary.WinDivert.Tests;

/// <summary>The exact bytes every built packet starts with.</summary>
public class IpHeaderWriterTests
{
    [Fact]
    public void Ipv4HeaderBytes()
    {
        byte[] packet = new byte[300];
        IpHeaderWriter.Write(packet, IPAddress.Parse("1.2.3.4"), IPAddress.Parse("5.6.7.8"), IpProtocol.Tcp);

        Assert.Equal("4500012C000000004006000001020304" + "05060708", Convert.ToHexString(packet, 0, 20));
        Assert.All(packet[20..], b => Assert.Equal(0, b));
    }

    [Fact]
    public void Ipv6HeaderBytes()
    {
        byte[] packet = new byte[340];
        IpHeaderWriter.Write(packet, IPAddress.Parse("2001:db8::1"), IPAddress.Parse("2001:db8::2"), IpProtocol.IcmpV6);

        Assert.Equal(
            "60000000012C3A40" + "20010DB8000000000000000000000001" + "20010DB8000000000000000000000002",
            Convert.ToHexString(packet, 0, 40));
        Assert.All(packet[40..], b => Assert.Equal(0, b));
    }

    [Fact]
    public void MixedFamiliesAreRefused()
        => Assert.Throws<ArgumentException>(() => IpHeaderWriter.Write(
            new byte[60], IPAddress.Parse("1.2.3.4"), IPAddress.Parse("2001:db8::2"), IpProtocol.Udp));
}
