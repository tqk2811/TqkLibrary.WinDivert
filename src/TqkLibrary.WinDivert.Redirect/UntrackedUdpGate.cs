using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;

namespace TqkLibrary.WinDivert.Redirect;

/// <summary>
/// Holds the first datagrams of an untracked UDP flow to a guarded port until its owner is known,
/// and remembers the flows that turned out to be nobody's.
/// </summary>
/// <remarks>
/// A new socket's first datagram reaches the NETWORK layer before the SOCKET event naming its
/// process, so it used to pass as untracked. For QUIC that one datagram is enough: the server
/// answers it, the client believes QUIC works, and everything after it is refused.
/// <para>
/// One instance is shared by the redirect pipelines and their fast path; keys hold the addresses,
/// so the families cannot meet. Flows of a guarded port owned by other applications pay one kernel
/// sweep on their first datagram and a dictionary read on each later one. Thread-safe.
/// </para>
/// </remarks>
public sealed class UntrackedUdpGate
{
    // A flow silent for this long is asked about again: its port may have a new owner.
    private const long ReleasedIdleMs = 30_000;
    private const int MaxFlows = 4096;
    // A first flight is a handful of datagrams. Past this the flow is only losing datagrams.
    private const int MaxHeldPerFlow = 32;

    private readonly HashSet<ushort> _ports;
    private readonly Func<long> _clock;
    private readonly ConcurrentDictionary<FlowKey, Flow> _flows = new();

    public UntrackedUdpGate(IEnumerable<ushort> guardedPorts, Func<long>? clock = null)
    {
        _ports = new HashSet<ushort>(guardedPorts ?? throw new ArgumentNullException(nameof(guardedPorts)));
        _clock = clock ?? (() => Environment.TickCount64);
    }

    public bool Guards(ushort destinationPort) => _ports.Contains(destinationPort);

    /// <summary>True for a flow already found to belong to no tracked process. Allocates nothing.</summary>
    public bool IsReleased(in FlowKey key)
    {
        if (!_flows.TryGetValue(key, out Flow? flow)) return false;
        long releasedAt = Volatile.Read(ref flow.LastSeen);
        if (releasedAt == 0) return false;  // still held
        long now = _clock();
        if (now - releasedAt > ReleasedIdleMs)
        {
            Remove(key, flow);
            return false;
        }
        Volatile.Write(ref flow.LastSeen, now);
        return true;
    }

    /// <summary>
    /// Takes a copy of the datagram, unless the flow was settled meanwhile. After
    /// <see cref="UdpHoldResult.HeldFirst"/> the caller must see to it that <see cref="Settle"/> runs.
    /// </summary>
    public UdpHoldResult Hold(in FlowKey key, byte[] buffer, int length, in WinDivertAddress address)
    {
        if (_flows.Count >= MaxFlows) ForgetReleased();

        Flow fresh = new Flow();
        Flow flow = _flows.GetOrAdd(key, fresh);
        lock (flow)
        {
            if (flow.Held is null) return UdpHoldResult.AlreadySettled;
            if (flow.Held.Count < MaxHeldPerFlow)
            {
                byte[] copy = new byte[length];
                Buffer.BlockCopy(buffer, 0, copy, 0, length);
                flow.Held.Add(new HeldDatagram(copy, address));
            }
            return ReferenceEquals(flow, fresh) ? UdpHoldResult.HeldFirst : UdpHoldResult.Held;
        }
    }

    /// <summary>
    /// Hands over what was held, in order. With <paramref name="release"/> later datagrams of the
    /// flow pass; otherwise the flow is forgotten, its owner being tracked from now on.
    /// <paramref name="deliver"/> runs under the flow's lock, so a datagram arriving meanwhile
    /// cannot overtake the held ones; it must be quick.
    /// </summary>
    public void Settle(in FlowKey key, bool release, Action<HeldDatagram>? deliver)
    {
        if (!_flows.TryGetValue(key, out Flow? flow)) return;
        lock (flow)
        {
            List<HeldDatagram>? held = flow.Held;
            if (held is null) return;
            try
            {
                if (deliver != null)
                    foreach (HeldDatagram datagram in held) deliver(datagram);
            }
            finally
            {
                flow.Held = null;
                if (release) Volatile.Write(ref flow.LastSeen, Math.Max(1, _clock()));
                else Remove(key, flow);
            }
        }
    }

    // The silent flows first: one still sending would be held again, and could lose datagrams.
    private void ForgetReleased()
    {
        long silentSince = _clock() - ReleasedIdleMs;
        ForgetReleased(silentSince);
        if (_flows.Count >= MaxFlows) ForgetReleased(long.MaxValue);
    }

    private void ForgetReleased(long lastSeenBefore)
    {
        foreach (KeyValuePair<FlowKey, Flow> kv in _flows)
        {
            long lastSeen = Volatile.Read(ref kv.Value.LastSeen);
            if (lastSeen != 0 && lastSeen < lastSeenBefore) Remove(kv.Key, kv.Value);
        }
    }

    // Only this very flow: the other family's pump may have put a new, held one under the key.
    private void Remove(in FlowKey key, Flow flow)
        => _flows.TryRemove(new KeyValuePair<FlowKey, Flow>(key, flow));

    private sealed class Flow
    {
        // Non-null while the owner is unknown. Guarded by a lock on the flow.
        public List<HeldDatagram>? Held = new List<HeldDatagram>();
        // Zero until released, then when it last sent.
        public long LastSeen;
    }
}
