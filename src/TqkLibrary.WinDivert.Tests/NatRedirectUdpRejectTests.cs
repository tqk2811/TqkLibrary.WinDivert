using System;
using System.Net;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using TqkLibrary.WinDivert.Native.Models;
using TqkLibrary.WinDivert.Packet;
using TqkLibrary.WinDivert.Packet.Enums;
using TqkLibrary.WinDivert.Packet.Models;
using TqkLibrary.WinDivert.Pipeline.Enums;
using TqkLibrary.WinDivert.Pipeline.Interfaces;
using TqkLibrary.WinDivert.Pipeline.Models;
using TqkLibrary.WinDivert.Redirect;
using TqkLibrary.WinDivert.Redirect.Enums;
using TqkLibrary.WinDivert.Redirect.Models;
using Xunit;
using FakeTracker = TqkLibrary.WinDivert.Tests.NatRedirectHeldSynTests.FakeTracker;
using RecordingInjector = TqkLibrary.WinDivert.Tests.NatRedirectHeldSynTests.RecordingInjector;

namespace TqkLibrary.WinDivert.Tests;

/// <summary>A refused datagram is dropped and answered with ICMP port unreachable.</summary>
public class NatRedirectUdpRejectTests
{
    private const int RelayPort = 5001;
    private const ushort LocalPort = 51000;
    private static readonly IPAddress Local = IPAddress.Parse("192.168.1.20");
    private static readonly IPAddress Remote = IPAddress.Parse("93.184.216.34");

    [Fact]
    public async Task ARejectedDatagramIsDroppedAndAnsweredInbound()
    {
        var nat = new NatTable();
        var injector = new RecordingInjector();
        PacketContext ctx = Datagram(injector);
        (uint, IPAddress, ushort, bool)? asked = null;

        bool passed = Invoke(Create(nat, (pid, address, port, v6) =>
        {
            asked = (pid, address, port, v6);
            return true;
        }), ctx);

        Assert.False(passed);
        Assert.Equal(PacketDisposition.Drop, ctx.Disposition);
        Assert.Equal((42u, Remote, (ushort)443, false), asked);
        Assert.Null(nat.Find(17, LocalPort, false));

        Assert.Equal(1, injector.Count);
        (byte[] packet, WinDivertAddress address) = await injector.NextAsync();
        ParsedPacket error = PacketParser.Default.TryParse(packet, packet.Length)!;
        Assert.Equal(IpProtocol.Icmp, error.Protocol);
        Assert.Equal(Remote, error.Source);
        Assert.Equal(Local, error.Destination);
        Assert.False(address.Outbound);
        Assert.False(address.Loopback);
        Assert.Equal(7u, address.Network.IfIdx);
    }

    // Switching the setting on has to stop a session that is already being relayed.
    [Fact]
    public void AFlowThatAlreadyHasANatEntryIsRejectedToo()
    {
        var nat = new NatTable();
        bool reject = false;
        var injector = new RecordingInjector();
        NatRedirectMiddleware middleware = Create(nat, (_, _, _, _) => reject);

        PacketContext first = Datagram(injector);
        Invoke(middleware, first);
        Assert.Equal(PacketDisposition.Modified, first.Disposition);
        Assert.NotNull(nat.Find(17, LocalPort, false));

        reject = true;
        PacketContext second = Datagram(injector);
        Invoke(middleware, second);

        Assert.Equal(PacketDisposition.Drop, second.Disposition);
        Assert.Equal(1, injector.Count);
    }

    // A sender that ignores the answer costs a drop per datagram, not an injection per datagram.
    [Fact]
    public void ABurstOfOneFlowIsDroppedWholeButAnsweredOnce()
    {
        var injector = new RecordingInjector();
        NatRedirectMiddleware middleware = Create(new NatTable(), (_, _, _, _) => true);

        // The clock is real, so a pause of the test machine may let a second answer through.
        for (int i = 0; i < 3; i++)
        {
            PacketContext ctx = Datagram(injector);
            Invoke(middleware, ctx);
            Assert.Equal(PacketDisposition.Drop, ctx.Disposition);
        }

        Assert.InRange(injector.Count, 1, 2);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ADatagramIsDroppedEvenWhenTheAnswerCannotBeInjected(bool throws)
    {
        var nat = new NatTable();
        PacketContext ctx = Datagram(new FailingInjector(throws));

        bool passed = Invoke(Create(nat, (_, _, _, _) => true), ctx);

        Assert.False(passed);
        Assert.Equal(PacketDisposition.Drop, ctx.Disposition);
        Assert.Null(nat.Find(17, LocalPort, false));
    }

    [Fact]
    public void ADatagramThatIsNotRejectedIsRedirectedAsBefore()
    {
        var nat = new NatTable();
        var injector = new RecordingInjector();
        PacketContext ctx = Datagram(injector);

        Invoke(Create(nat, (_, _, _, _) => false), ctx);

        Assert.Equal(PacketDisposition.Modified, ctx.Disposition);
        Assert.NotNull(nat.Find(17, LocalPort, false));
        Assert.Equal(0, injector.Count);
    }

    [Fact]
    public void APredicateThatThrowsRejects()
    {
        var nat = new NatTable();
        var injector = new RecordingInjector();
        PacketContext ctx = Datagram(injector);

        bool passed = Invoke(Create(nat, (_, _, _, _) => throw new InvalidOperationException("boom")), ctx);

        Assert.False(passed);
        Assert.Equal(PacketDisposition.Drop, ctx.Disposition);
        Assert.Null(nat.Find(17, LocalPort, false));
    }

    private static NatRedirectMiddleware Create(NatTable nat, UdpRejectPredicate reject)
    {
        var tracker = new FakeTracker();
        tracker.TrackUdp(LocalPort);
        return new NatRedirectMiddleware(
            nat, tracker, RelayPorts.Ipv4Only(0, RelayPort), RedirectProtocol.Udp, rootProcessId: 1,
            NullLogger<NatRedirectMiddleware>.Instance, shouldRejectUdp: reject);
    }

    private static bool Invoke(NatRedirectMiddleware middleware, PacketContext ctx)
    {
        bool passed = false;
        middleware.Invoke(ctx, _ => { passed = true; });
        return passed;
    }

    // An outbound IPv4 datagram Local:LocalPort -> Remote:443 on a real interface.
    private static PacketContext Datagram(IPacketInjector injector)
    {
        byte[] packet = new byte[32];
        packet[0] = 0x45;
        packet[3] = 32;
        packet[8] = 64;
        packet[9] = 17;
        Local.GetAddressBytes().CopyTo(packet, 12);
        Remote.GetAddressBytes().CopyTo(packet, 16);
        packet[20] = LocalPort >> 8;
        packet[21] = LocalPort & 0xFF;
        packet[22] = 443 >> 8;
        packet[23] = 443 & 0xFF;
        packet[25] = 12;

        var ctx = new PacketContext(packet, injector, default)
        {
            Length = packet.Length,
            Packet = PacketParser.Default.TryParse(packet, packet.Length),
        };
        ctx.Address.Outbound = true;
        ctx.Address.Loopback = false;
        ctx.Address.Network.IfIdx = 7;
        return ctx;
    }

    private sealed class FailingInjector : IPacketInjector
    {
        private readonly bool _throws;

        public FailingInjector(bool throws) => _throws = throws;

        public bool Inject(byte[] buffer, int length, in WinDivertAddress addr)
            => _throws ? throw new InvalidOperationException("boom") : false;
    }
}
