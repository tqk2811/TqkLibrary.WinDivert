namespace TqkLibrary.WinDivert.Redirect.Models;

/// <summary>A captured datagram kept aside, with the address it has to be injected with.</summary>
public readonly struct HeldDatagram
{
    public HeldDatagram(byte[] packet, in WinDivertAddress address)
    {
        Packet = packet;
        Address = address;
    }

    /// <summary>The whole packet, from its IP header on. A copy of its own.</summary>
    public byte[] Packet { get; }

    public WinDivertAddress Address { get; }
}
