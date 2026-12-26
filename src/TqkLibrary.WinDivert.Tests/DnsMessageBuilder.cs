using System.Text;

namespace TqkLibrary.WinDivert.Tests;

/// <summary>Builds DNS messages carrying HTTPS records, byte by byte.</summary>
internal static class DnsMessageBuilder
{
    public const ushort TypeA = 1;
    public const ushort TypeCname = 5;
    public const ushort TypeSvcb = 64;
    public const ushort TypeHttps = 65;

    // The ech value of a real Cloudflare record: one ECHConfig of version 0xfe0d whose public
    // name is cloudflare-ech.com.
    public static readonly byte[] RealEchValue = Convert.FromBase64String(
        "AEX+DQBBAgAgACBkfNKIF1DYZWhPkEgBL7q9DXpLf+HtlJsMV8PAxxIRAAAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=");

    // A compression pointer to the name of the question, which always starts at offset 12.
    public static readonly byte[] PointerToQuestion = { 0xC0, 0x0C };

    public static byte[] Name(string name)
    {
        var bytes = new List<byte>();
        foreach (string label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(Encoding.ASCII.GetBytes(label));
        }
        bytes.Add(0);
        return bytes.ToArray();
    }

    public static byte[] Response(params byte[][] answers) => Message(0x8180, answers);

    public static byte[] Message(ushort flags, params byte[][] answers)
    {
        var bytes = new List<byte> { 0x12, 0x34 };
        Add16(bytes, flags);
        Add16(bytes, 1);                        // QDCOUNT
        Add16(bytes, (ushort)answers.Length);   // ANCOUNT
        Add16(bytes, 0);
        Add16(bytes, 0);
        bytes.AddRange(Name("example.com"));
        Add16(bytes, TypeHttps);
        Add16(bytes, 1);                        // IN
        foreach (byte[] answer in answers) bytes.AddRange(answer);
        return bytes.ToArray();
    }

    public static byte[] Record(ushort type, byte[] data, byte[]? owner = null)
    {
        var bytes = new List<byte>(owner ?? PointerToQuestion);
        Add16(bytes, type);
        Add16(bytes, 1);                        // IN
        bytes.AddRange(new byte[] { 0, 0, 1, 0x2C });
        Add16(bytes, (ushort)data.Length);
        bytes.AddRange(data);
        return bytes.ToArray();
    }

    /// <summary>RDATA of an HTTPS record: priority 1, target ".", then the parameters.</summary>
    public static byte[] ServiceBinding(params (ushort Key, byte[] Value)[] parameters)
    {
        var bytes = new List<byte> { 0, 1, 0 };
        foreach ((ushort key, byte[] value) in parameters)
        {
            Add16(bytes, key);
            Add16(bytes, (ushort)value.Length);
            bytes.AddRange(value);
        }
        return bytes.ToArray();
    }

    /// <summary>The usual shape: alpn=h3,h2, ipv4hint, ech, ipv6hint.</summary>
    public static byte[] HttpsRecord(byte[]? ech, byte[]? owner = null)
    {
        var parameters = new List<(ushort, byte[])>
        {
            (1, new byte[] { 2, (byte)'h', (byte)'3', 2, (byte)'h', (byte)'2' }),
            (4, new byte[] { 104, 16, 1, 1 }),
        };
        if (ech != null) parameters.Add((5, ech));
        parameters.Add((6, new byte[] { 0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x68, 0x10, 1, 1 }));
        return Record(TypeHttps, ServiceBinding(parameters.ToArray()), owner);
    }

    public static int IndexOf(byte[] haystack, byte[] needle)
        => haystack.AsSpan().IndexOf(needle);

    private static void Add16(List<byte> bytes, ushort value)
    {
        bytes.Add((byte)(value >> 8));
        bytes.Add((byte)value);
    }
}
