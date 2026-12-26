using System.Net;

namespace TqkLibrary.WinDivert.Redirect;

/// <summary>
/// Asked for every datagram of a tracked UDP flow, on the packet path: should it be refused? True
/// drops it and answers the sender (QUIC Version Negotiation, or ICMP "port unreachable"), so the application learns at once
/// that this port does not answer instead of retrying into silence (a browser falls back from
/// QUIC to TCP this way).
/// </summary>
/// <remarks>
/// Unlike <see cref="UdpRedirectPredicate"/> it is also asked about flows that already have a NAT
/// entry, so that a setting switched on catches a session that is already running.
///
/// Called on the pump thread, so it must be quick and must not throw; a throw counts as true,
/// which never leaks. Null means nothing is refused.
/// </remarks>
/// <param name="processId">The tracked process the datagram belongs to.</param>
/// <param name="destinationAddress">Where the process is really sending it.</param>
/// <param name="destinationPort">The real destination port.</param>
/// <param name="isIpv6">Which address family — the two have independent port spaces.</param>
public delegate bool UdpRejectPredicate(
    uint processId, IPAddress destinationAddress, ushort destinationPort, bool isIpv6);
