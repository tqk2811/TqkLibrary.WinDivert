using System;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using TqkLibrary.WinDivert.Flow.Models;
using TqkLibrary.WinDivert.Native.Models;
using TqkLibrary.WinDivert.Packet;
using TqkLibrary.WinDivert.Packet.Models;
using TqkLibrary.WinDivert.Pipeline.Enums;
using TqkLibrary.WinDivert.Pipeline.Models;
using TqkLibrary.WinDivert.Redirect;
using TqkLibrary.WinDivert.Redirect.Enums;
using TqkLibrary.WinDivert.Redirect.Models;
using Xunit;
using FakeTracker = TqkLibrary.WinDivert.Tests.NatRedirectHeldSynTests.FakeTracker;
using RecordingInjector = TqkLibrary.WinDivert.Tests.NatRedirectHeldSynTests.RecordingInjector;

namespace TqkLibrary.WinDivert.Tests;

/// <summary>
/// A new socket's first datagram arrives before anyone knows whose it is. To a guarded port it
/// waits for the answer instead of leaving: one QUIC datagram that got out was answered by the
/// server, and the browser then hung on a session whose later datagrams were all refused.
/// </summary>
public class NatRedirectHeldUdpTests
{
    private const string Client = "192.168.1.20";
    private const string Server = "93.184.216.34";
    private const ushort LocalPort = 51000;

    private readonly RecordingInjector _injector = new();
    private readonly UntrackedUdpGate _gate = new(new ushort[] { 443 });
    private readonly NatTable _nat = new();

    [Fact]
    public async Task TheFirstDatagramOfATrackedProcessIsRefusedAndNeverLeaves()
    {
        var tracker = new FakeTracker();
        tracker.OnSweep = () => tracker.TrackUdp(LocalPort);

        PacketContext ctx = Datagram(1);
        Assert.False(Invoke(Create(tracker, reject: true), ctx));
        Assert.Equal(PacketDisposition.Drop, ctx.Disposition);

        (byte[] packet, WinDivertAddress address) = await _injector.NextAsync();
        ParsedPacket answer = PacketParser.Default.TryParse(packet, packet.Length)!;
        Assert.False(address.Outbound);
        Assert.Equal(7u, address.Network.IfIdx);
        Assert.Equal(IPAddress.Parse(Server), answer.Source);
        Assert.True(answer.IsUdp);  // QUIC, not the ICMP error that never reaches the socket
        Assert.Equal(443, answer.SourcePort);
        Assert.Equal(0, answer.Buffer[answer.Udp.PayloadOffset + 4]);  // version 0: Version Negotiation
        await Task.Delay(100);
        Assert.Equal(0, _injector.Count);
    }

    [Fact]
    public async Task ATrackedDatagramThatIsNotRefusedGoesToTheRelay()
    {
        var tracker = new FakeTracker();
        tracker.OnSweep = () => tracker.TrackUdp(LocalPort);

        Invoke(Create(tracker, reject: false), Datagram(1));

        (byte[] packet, WinDivertAddress address) = await _injector.NextAsync();
        Assert.True(address.Loopback);
        Assert.Equal(5001, PacketParser.Default.TryParse(packet, packet.Length)!.DestinationPort);
        Assert.NotNull(_nat.Find(17, LocalPort, false));
    }

    [Fact]
    public async Task AnotherApplicationsDatagramsAllLeaveInOrderAndLaterOnesAreNotHeld()
    {
        using var sweep = new ManualResetEventSlim(false);
        var tracker = new FakeTracker { Gate = sweep };
        NatRedirectMiddleware middleware = Create(tracker, reject: true);

        for (byte i = 1; i <= 3; i++) Assert.False(Invoke(middleware, Datagram(i)));
        Assert.Equal(0, _injector.Count);
        sweep.Set();

        for (byte i = 1; i <= 3; i++)
        {
            (byte[] packet, WinDivertAddress address) = await _injector.NextAsync();
            Assert.Equal(i, packet[^1]);
            Assert.True(address.Outbound);
        }
        Assert.True(SpinWait.SpinUntil(() => _gate.IsReleased(Key()), TimeSpan.FromSeconds(5)));
        Assert.True(Invoke(middleware, Datagram(4)));
        Assert.Equal(1, tracker.Sweeps);
        Assert.Equal(0, _injector.Count);
    }

    [Fact]
    public void AnUnguardedPortIsNotHeld()
        => Assert.True(Invoke(Create(new FakeTracker(), reject: true), Datagram(1, port: 3478)));

    // The pump's fast path runs first, so it has to know about the gate as well.
    [Fact]
    public void TheFastPathLeavesAnUndecidedFlowToThePipeline()
    {
        var bypass = new UntrackedEgressBypass(
            new FakeTracker(), RelayPorts.Ipv4Only(5000, 5001), RedirectProtocol.All, _gate);
        PacketContext ctx = Datagram(1);
        PacketContext other = Datagram(1, port: 3478);

        Assert.False(bypass.ShouldRelease(ctx.Buffer, ctx.Address));
        Assert.True(bypass.ShouldRelease(other.Buffer, other.Address));

        _gate.Hold(Key(), ctx.Buffer, ctx.Length, ctx.Address);
        Assert.False(bypass.ShouldRelease(ctx.Buffer, ctx.Address));
        _gate.Settle(Key(), release: true, deliver: null);
        Assert.True(bypass.ShouldRelease(ctx.Buffer, ctx.Address));
    }

    [Fact]
    public void AReleasedFlowThatFellSilentIsAskedAboutAgain()
    {
        long now = 1000;
        var gate = new UntrackedUdpGate(new ushort[] { 443 }, () => now);
        PacketContext ctx = Datagram(1);
        Assert.Equal(UdpHoldResult.HeldFirst, gate.Hold(Key(), ctx.Buffer, ctx.Length, ctx.Address));
        Assert.Equal(UdpHoldResult.Held, gate.Hold(Key(), ctx.Buffer, ctx.Length, ctx.Address));
        gate.Settle(Key(), release: true, deliver: null);
        Assert.Equal(UdpHoldResult.AlreadySettled, gate.Hold(Key(), ctx.Buffer, ctx.Length, ctx.Address));

        now += 20_000;
        Assert.True(gate.IsReleased(Key()));
        now += 20_000;                          // 40 s old, but heard from 20 s ago
        Assert.True(gate.IsReleased(Key()));
        now += 40_000;
        Assert.False(gate.IsReleased(Key()));
        Assert.Equal(UdpHoldResult.HeldFirst, gate.Hold(Key(), ctx.Buffer, ctx.Length, ctx.Address));
    }

    [Fact]
    public async Task APumpThatStopsMeanwhileInjectsNothingAndLeavesNoFlowHeld()
    {
        using var sweep = new ManualResetEventSlim(false);
        using var stop = new CancellationTokenSource();
        var tracker = new FakeTracker { Gate = sweep };
        PacketContext ctx = Datagram(1, token: stop.Token);
        Invoke(Create(tracker, reject: true), ctx);
        stop.Cancel();
        sweep.Set();

        UdpHoldResult result = UdpHoldResult.Held;
        for (int i = 0; i < 100 && result != UdpHoldResult.HeldFirst; i++)
        {
            await Task.Delay(50);
            result = _gate.Hold(Key(), ctx.Buffer, ctx.Length, ctx.Address);
        }
        Assert.Equal(UdpHoldResult.HeldFirst, result);
        Assert.Equal(0, _injector.Count);
    }

    [Fact]
    public void AFailedDeliveryDoesNotLeaveTheFlowHeld()
    {
        PacketContext ctx = Datagram(1);
        _gate.Hold(Key(), ctx.Buffer, ctx.Length, ctx.Address);
        Assert.Throws<InvalidOperationException>(
            () => _gate.Settle(Key(), release: false, _ => throw new InvalidOperationException()));
        Assert.Equal(UdpHoldResult.HeldFirst, _gate.Hold(Key(), ctx.Buffer, ctx.Length, ctx.Address));
    }

    [Fact]
    public void AFlowKeepsABoundedNumberOfDatagrams()
    {
        PacketContext ctx = Datagram(1);
        for (int i = 0; i < 100; i++) _gate.Hold(Key(), ctx.Buffer, ctx.Length, ctx.Address);
        int delivered = 0;
        _gate.Settle(Key(), release: true, _ => delivered++);
        Assert.Equal(32, delivered);
    }

    [Fact]
    public void AFullTableForgetsTheSilentFlowsAndNotTheOnesStillSending()
    {
        long now = 1000;
        var gate = new UntrackedUdpGate(new ushort[] { 443 }, () => now);
        PacketContext ctx = Datagram(1);
        for (int i = 0; i < 4096; i++) Release((ushort)(1000 + i));
        now += 20_000;
        Assert.True(gate.IsReleased(Key(1000)));
        now += 20_000;
        Release(60000);

        Assert.True(gate.IsReleased(Key(1000)));
        Assert.False(gate.IsReleased(Key(1001)));

        void Release(ushort port)
        {
            gate.Hold(Key(port), ctx.Buffer, ctx.Length, ctx.Address);
            gate.Settle(Key(port), release: true, deliver: null);
        }
    }

    private NatRedirectMiddleware Create(FakeTracker tracker, bool reject)
        => new NatRedirectMiddleware(
            _nat, tracker, RelayPorts.Ipv4Only(5000, 5001), RedirectProtocol.All, rootProcessId: 1,
            NullLogger<NatRedirectMiddleware>.Instance, shouldRejectUdp: (_, _, _, _) => reject, udpGate: _gate);

    private static FlowKey Key(ushort localPort = LocalPort) => new FlowKey(17, IPAddress.Parse(Client), localPort, IPAddress.Parse(Server), 443);

    private static bool Invoke(NatRedirectMiddleware middleware, PacketContext ctx)
    {
        bool passed = false;
        middleware.Invoke(ctx, _ => { passed = true; });
        return passed;
    }

    // A QUIC Initial whose last byte tells the datagrams apart.
    private PacketContext Datagram(byte mark, ushort port = 443, CancellationToken token = default)
    {
        byte[] payload = QuicVersionNegotiationBuilderTests.Initial.Append(mark).ToArray();
        byte[] packet = UdpDatagramBuilder.Build(IPAddress.Parse(Client), LocalPort, IPAddress.Parse(Server), port, payload);
        var ctx = new PacketContext(packet, _injector, token)
        {
            Length = packet.Length,
            Packet = PacketParser.Default.TryParse(packet, packet.Length),
        };
        ctx.Address.Outbound = true;
        ctx.Address.Network.IfIdx = 7;
        return ctx;
    }
}
