namespace TqkLibrary.WinDivert.SecureDns;

/// <summary>
/// Makes the Encrypted Client Hello keys published in the HTTPS (65) and SVCB (64) records of a
/// DNS response unusable (RFC 9460; the <c>ech</c> parameter holds an ECHConfigList).
/// </summary>
/// <remarks>
/// Nothing is removed. The version of every ECHConfig of a known draft is overwritten with
/// <see cref="NeutralVersion"/>, which clients must skip as unknown, so ECH is not offered. The
/// message keeps its length — no lengths, offsets or compression pointers to fix up — and a record
/// that lists <c>ech</c> in <c>mandatory</c> stays well formed, which deleting the parameter
/// would break.
/// </remarks>
public static class EchConfigNeutralizer
{
    /// <summary>
    /// The version written over a known one. It is assigned to no ECH draft (those are 0xfeXX;
    /// the final one is 0xfe0d) and follows the GREASE pattern of RFC 8701, which keeps it from
    /// being assigned a meaning later.
    /// </summary>
    public const ushort NeutralVersion = 0x0A0A;

    // Draft-08 through draft-13; 0xfe0d is what the RFC and today's browsers use.
    private const ushort FirstKnownVersion = 0xFE08;
    private const ushort LastKnownVersion = 0xFE0D;

    private const int HeaderLength = 12;
    private const int TypeSvcb = 64;
    private const int TypeHttps = 65;
    private const int ClassInternet = 1;
    private const int KeyEch = 5;

    /// <summary>
    /// Rewrites in place the DNS response at <paramref name="offset"/> of <paramref name="wire"/>.
    /// Returns how many ECHConfigs were changed. Never throws: a query, or anything malformed or
    /// truncated, ends the walk, and nothing outside an <c>ech</c> parameter is ever written.
    /// </summary>
    public static int Neutralize(byte[] wire, int offset, int length)
    {
        if (wire == null || offset < 0 || length < HeaderLength || offset > wire.Length - length) return 0;
        // QR: a query carries no answers to act on.
        if ((wire[offset + 2] & 0x80) == 0) return 0;

        int end = offset + length;
        int questions = ReadUInt16(wire, offset + 4);
        // Answer, authority and additional records have the same shape.
        int records = ReadUInt16(wire, offset + 6) + ReadUInt16(wire, offset + 8) + ReadUInt16(wire, offset + 10);

        int position = offset + HeaderLength;
        for (int i = 0; i < questions; i++)
        {
            if (!TrySkipName(wire, ref position, end, allowPointer: true) || end - position < 4) return 0;
            position += 4;  // QTYPE, QCLASS
        }

        int changed = 0;
        for (int i = 0; i < records; i++)
        {
            // TYPE, CLASS, TTL, RDLENGTH
            if (!TrySkipName(wire, ref position, end, allowPointer: true) || end - position < 10) break;
            int type = ReadUInt16(wire, position);
            int recordClass = ReadUInt16(wire, position + 2);
            int dataLength = ReadUInt16(wire, position + 8);
            position += 10;
            if (dataLength > end - position) break;

            if ((type == TypeHttps || type == TypeSvcb) && recordClass == ClassInternet
                && !TryNeutralizeServiceBinding(wire, position, position + dataLength, ref changed))
                break;
            position += dataLength;
        }
        return changed;
    }

    // RDATA: SvcPriority, TargetName (never compressed), then key / length / value triples.
    private static bool TryNeutralizeServiceBinding(byte[] wire, int position, int end, ref int changed)
    {
        if (end - position < 2) return false;
        position += 2;
        if (!TrySkipName(wire, ref position, end, allowPointer: false)) return false;

        while (position < end)
        {
            if (end - position < 4) return false;
            int key = ReadUInt16(wire, position);
            int valueLength = ReadUInt16(wire, position + 2);
            position += 4;
            if (valueLength > end - position) return false;
            if (key == KeyEch && !TryNeutralizeConfigList(wire, position, position + valueLength, ref changed))
                return false;
            position += valueLength;
        }
        return true;
    }

    // ECHConfigList: total length, then { version, length, contents } entries.
    private static bool TryNeutralizeConfigList(byte[] wire, int position, int end, ref int changed)
    {
        if (end - position < 2) return false;
        int listLength = ReadUInt16(wire, position);
        position += 2;
        if (listLength != end - position) return false;

        while (position < end)
        {
            if (end - position < 4) return false;
            int version = ReadUInt16(wire, position);
            int contentsLength = ReadUInt16(wire, position + 2);
            if (contentsLength > end - position - 4) return false;
            if (version >= FirstKnownVersion && version <= LastKnownVersion)
            {
                wire[position] = NeutralVersion >> 8;
                wire[position + 1] = NeutralVersion & 0xFF;
                changed++;
            }
            position += 4 + contentsLength;
        }
        return true;
    }

    // Moves past a domain name. A compression pointer ends it; its target is not followed.
    private static bool TrySkipName(byte[] wire, ref int position, int end, bool allowPointer)
    {
        while (position < end)
        {
            int label = wire[position];
            if (label == 0)
            {
                position++;
                return true;
            }
            if ((label & 0xC0) == 0xC0)
            {
                if (!allowPointer || end - position < 2) return false;
                position += 2;
                return true;
            }
            // 0x40 and 0x80 are reserved label types.
            if ((label & 0xC0) != 0) return false;
            position += 1 + label;
        }
        return false;
    }

    private static int ReadUInt16(byte[] wire, int at) => (wire[at] << 8) | wire[at + 1];
}
