namespace TqkLibrary.WinDivert.SecureDns;

/// <summary>
/// Asked for a DNS answer on its way to a process: should the Encrypted Client Hello key in it be
/// made unusable, so that the client connects with its real server name readable?
/// </summary>
/// <remarks>
/// Called on the pump thread and, for answers resolved over HTTPS, on background threads, so it
/// must be thread-safe, quick and not throw. A throw leaves the answer as it was.
/// </remarks>
/// <param name="processId">The tracked process the answer goes to; null when the owner is unknown.</param>
public delegate bool EchStripPredicate(uint? processId);
