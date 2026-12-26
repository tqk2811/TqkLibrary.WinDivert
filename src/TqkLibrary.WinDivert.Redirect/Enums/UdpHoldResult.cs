namespace TqkLibrary.WinDivert.Redirect.Enums;

/// <summary>What <see cref="UntrackedUdpGate.Hold"/> did with a datagram.</summary>
public enum UdpHoldResult
{
    /// <summary>Held, and the first of its flow: the caller starts the decision.</summary>
    HeldFirst,

    /// <summary>Held (or discarded, past the limit) behind an earlier one.</summary>
    Held,

    /// <summary>Not taken: the flow was decided in the meantime, so the caller looks again.</summary>
    AlreadySettled,
}
