using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using TqkLibrary.WinDivert.Flow.Interfaces;
using TqkLibrary.WinDivert.Packet;
using TqkLibrary.WinDivert.Pipeline.Enums;
using TqkLibrary.WinDivert.Pipeline.Models;
using TqkLibrary.WinDivert.SecureDns;
using Xunit;
using static TqkLibrary.WinDivert.Tests.DnsMessageBuilder;

namespace TqkLibrary.WinDivert.Tests;

/// <summary>Which incoming DNS answers lose their ECH keys, and what becomes of the packet.</summary>
public class DnsEchStripMiddlewareTests
{
    private static readonly IPAddress Client = IPAddress.Parse("192.168.1.20");
    private static readonly IPAddress Server = IPAddress.Parse("192.168.1.1");
    private const ushort ClientPort = 50123;

    [Fact]
    public void AnAnswerToATrackedSocketIsRewrittenForItsOwnerAndPassedOn()
    {
        var tracker = new NatRedirectHeldSynTests.FakeTracker();
        tracker.TrackUdp(ClientPort);
        var asked = new List<uint?>();
        PacketContext ctx = Answer(Response(HttpsRecord(RealEchValue)));
        byte[] before = ctx.Buffer.ToArray();

        bool passed = Invoke(tracker, pid => { asked.Add(pid); return true; }, ctx);

        Assert.True(passed);
        Assert.Equal(new uint?[] { 42 }, asked);
        Assert.Equal(PacketDisposition.Modified, ctx.Disposition);
        Assert.False(ctx.ChecksumsUpdated);
        Assert.Equal(before.Length, ctx.Buffer.Length);
        Assert.Equal(2, before.Zip(ctx.Buffer).Count(pair => pair.First != pair.Second));
    }

    [Fact]
    public void AnAnswerToAnUnknownSocketAsksWithNoPid()
    {
        var asked = new List<uint?>();
        PacketContext ctx = Answer(Response(HttpsRecord(RealEchValue)));

        Invoke(new NatRedirectHeldSynTests.FakeTracker(), pid => { asked.Add(pid); return true; }, ctx);

        Assert.Equal(new uint?[] { null }, asked);
        Assert.Equal(PacketDisposition.Modified, ctx.Disposition);
    }

    [Fact]
    public void APredicateThatSaysNoLeavesTheBytesAsTheyWere()
        => AssertPassedUnchanged(_ => false, Answer(Response(HttpsRecord(RealEchValue))));

    [Fact]
    public void APredicateThatThrowsLeavesTheAnswerAsItWas()
        => AssertPassedUnchanged(_ => throw new InvalidOperationException("broke"), Answer(Response(HttpsRecord(RealEchValue))));

    [Fact]
    public void AnAnswerWithNothingToChangeIsNotMarked()
        => AssertPassedUnchanged(_ => true, Answer(Response(HttpsRecord(ech: null))));

    [Fact]
    public void AnOutboundPacketFromPort53IsNotAnAnswerToUs()
    {
        PacketContext ctx = Answer(Response(HttpsRecord(RealEchValue)));
        ctx.Address.Outbound = true;

        AssertPassedUnchanged(_ => true, ctx);
    }

    private static void AssertPassedUnchanged(EchStripPredicate predicate, PacketContext ctx)
    {
        byte[] before = ctx.Buffer.ToArray();

        Assert.True(Invoke(new NatRedirectHeldSynTests.FakeTracker(), predicate, ctx));

        Assert.Equal(PacketDisposition.Pass, ctx.Disposition);
        Assert.Equal(before, ctx.Buffer);
    }

    private static bool Invoke(ISocketTracker tracker, EchStripPredicate predicate, PacketContext ctx)
    {
        bool passed = false;
        new DnsEchStripMiddleware(tracker, predicate, NullLogger<DnsEchStripMiddleware>.Instance)
            .Invoke(ctx, _ => passed = true);
        return passed;
    }

    // An inbound server:53 -> client:ClientPort datagram, as the pump would hand it over.
    internal static PacketContext Answer(byte[] dns)
    {
        byte[] packet = new DnsReplyPacketBuilder().Build(Server, Client, ClientPort, dns);
        var ctx = new PacketContext(packet, new NatRedirectHeldSynTests.RecordingInjector(), CancellationToken.None)
        {
            Length = packet.Length,
            Packet = new PacketParser().TryParse(packet, packet.Length),
        };
        ctx.Address.Outbound = false;
        return ctx;
    }
}
