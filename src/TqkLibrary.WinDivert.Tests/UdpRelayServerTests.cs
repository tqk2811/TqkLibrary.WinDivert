using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TqkLibrary.WinDivert.Redirect;
using TqkLibrary.WinDivert.Redirect.Interfaces;
using TqkLibrary.WinDivert.Redirect.Models;
using Xunit;

namespace TqkLibrary.WinDivert.Tests;

/// <summary>
/// The UDP relay's receive loop must survive what one flow can throw at it: an ICMP port
/// unreachable from an earlier send, or a handler that faults. Loopback only, no driver.
/// </summary>
public class UdpRelayServerTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(5);

    [Fact]
    public async Task ReplyToAClosedProcessPortDoesNotStopTheRelay()
    {
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var nat = new AnyPortNatTable();
        var received = new BlockingCollection<byte[]>();
        using var relay = new UdpRelayServer(nat, (dg, _) => { received.Add(dg.Payload); return null; });
        relay.Start();

        int closedPort;
        using (var gone = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            closedPort = ((IPEndPoint)gone.Client.LocalEndPoint!).Port;
        await relay.InjectReplyToProcessAsync((ushort)closedPort, new byte[] { 1 });
        await Task.Delay(200);

        await client.SendAsync(new byte[] { 42 }, 1, new IPEndPoint(IPAddress.Loopback, relay.Port));

        Assert.True(received.TryTake(out var got, Patience), "relay stopped receiving after ICMP port unreachable");
        Assert.Equal(42, got![0]);
    }

    [Fact]
    public async Task AFaultingHandlerDoesNotStopTheRelay()
    {
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var nat = new AnyPortNatTable();
        var received = new BlockingCollection<byte[]>();
        using var relay = new UdpRelayServer(nat, (dg, _) =>
        {
            byte[] payload = dg.Payload;
            if (payload[0] == 0) throw new InvalidOperationException("boom");
            received.Add(payload);
            return null;
        });
        relay.Start();
        var relayEndPoint = new IPEndPoint(IPAddress.Loopback, relay.Port);

        await client.SendAsync(new byte[] { 0 }, 1, relayEndPoint);
        await Task.Delay(200);
        await client.SendAsync(new byte[] { 7 }, 1, relayEndPoint);

        Assert.True(received.TryTake(out var got, Patience), "relay stopped receiving after the handler threw");
        Assert.Equal(7, got![0]);
    }

    /// <summary>Resolves every source port to one flow, so each datagram reaches the handler.</summary>
    private sealed class AnyPortNatTable : INatTable
    {
        public int Count => 1;
        public bool Upsert(NatEntry entry) => true;
        public NatEntry? Find(byte protocol, ushort srcPort, bool isIpv6)
            => new NatEntry(1, protocol, IPAddress.Loopback, srcPort, IPAddress.Loopback, 9, 0, 0);
        public bool Remove(byte protocol, ushort srcPort, bool isIpv6) => true;
        public void MarkClosed(byte protocol, ushort srcPort, bool isIpv6) { }
    }
}
