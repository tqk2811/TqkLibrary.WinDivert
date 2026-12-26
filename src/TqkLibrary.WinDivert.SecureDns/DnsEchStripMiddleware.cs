using System;
using Microsoft.Extensions.Logging;
using TqkLibrary.WinDivert.Packet;
using TqkLibrary.WinDivert.Pipeline;

namespace TqkLibrary.WinDivert.SecureDns;

/// <summary>
/// Rewrites classic DNS answers (UDP source port 53) coming in, so that the Encrypted Client Hello
/// keys in their HTTPS records are unusable for the processes the predicate names. See
/// <see cref="EchConfigNeutralizer"/>.
/// </summary>
/// <remarks>
/// The packet goes on down the pipeline either way; a changed one is marked so the pump
/// recomputes its checksums. Answers this cannot see: DNS over TCP, the client's own DNS over
/// HTTPS, and answers injected by <see cref="DnsOverHttpsMiddleware"/>, which strips its own.
/// </remarks>
public sealed class DnsEchStripMiddleware : IPacketMiddleware
{
    private const ushort DnsPort = 53;

    private readonly ISocketTracker _tracker;
    private readonly EchStripPredicate _shouldStrip;
    private readonly ILogger<DnsEchStripMiddleware> _logger;

    public DnsEchStripMiddleware(
        ISocketTracker tracker,
        EchStripPredicate shouldStrip,
        ILogger<DnsEchStripMiddleware> logger)
    {
        _tracker = tracker ?? throw new ArgumentNullException(nameof(tracker));
        _shouldStrip = shouldStrip ?? throw new ArgumentNullException(nameof(shouldStrip));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public void Invoke(PacketContext ctx, PacketDelegate next)
    {
        ParsedPacket? p = ctx.Packet;
        if (p != null && p.IsUdp && p.SourcePort == DnsPort && !ctx.Address.Outbound)
            Strip(ctx, p);
        next(ctx);
    }

    private void Strip(PacketContext ctx, ParsedPacket p)
    {
        try
        {
            // An answer's destination is the local socket that asked.
            uint? pid = _tracker.TryGetUdpProcessId(p.Destination, p.DestinationPort, out uint found) ? found : null;
            if (!_shouldStrip(pid)) return;

            int payloadOffset = p.Udp.PayloadOffset;
            int available = ctx.Length - payloadOffset;
            int udpPayloadLen = p.Udp.PayloadLength;
            int payloadLen = (udpPayloadLen >= 0 && udpPayloadLen < available) ? udpPayloadLen : available;

            int changed = EchConfigNeutralizer.Neutralize(ctx.Buffer, payloadOffset, payloadLen);
            if (changed == 0) return;
            ctx.MarkModified();
            if (_logger.IsEnabled(LogLevel.Debug))
                _logger.LogDebug("made {Count} ECH config(s) unusable in the DNS answer for {Client}:{ClientPort} (pid={Pid})",
                    changed, p.Destination, p.DestinationPort, pid);
        }
        catch (Exception ex)
        {
            // The answer goes on as it came.
            _logger.LogDebug(ex, "ECH strip failed");
        }
    }
}
