using TqkLibrary.WinDivert.SecureDns;
using Xunit;
using static TqkLibrary.WinDivert.Tests.DnsMessageBuilder;

namespace TqkLibrary.WinDivert.Tests;

/// <summary>
/// The ECH keys of a DNS answer are made unusable in place: only the version of each known
/// ECHConfig changes, and no input, however broken, makes it throw or write elsewhere.
/// </summary>
public class EchConfigNeutralizerTests
{
    private const byte Guard = 0xEE;

    [Fact]
    public void OnlyTheVersionOfARealRecordChanges()
    {
        byte[] wire = Response(HttpsRecord(RealEchValue));
        byte[] expected = (byte[])wire.Clone();
        int version = IndexOf(wire, RealEchValue) + 2;
        expected[version] = 0x0A;
        expected[version + 1] = 0x0A;

        Assert.Equal(1, EchConfigNeutralizer.Neutralize(wire, 0, wire.Length));

        Assert.Equal(expected, wire);
    }

    [Fact]
    public void ASecondPassFindsNothingLeft()
    {
        byte[] wire = Response(HttpsRecord(RealEchValue));
        EchConfigNeutralizer.Neutralize(wire, 0, wire.Length);

        Assert.Equal(0, EchConfigNeutralizer.Neutralize(wire, 0, wire.Length));
    }

    [Fact]
    public void EveryKnownConfigOfAListIsChangedAndAnUnknownOneIsLeft()
    {
        byte[] list =
        {
            0, 18,
            0xFE, 0x0D, 0, 2, 0xAA, 0xBB,
            0x12, 0x34, 0, 2, 0xCC, 0xDD,
            0xFE, 0x08, 0, 2, 0xEE, 0xFF,
        };
        byte[] wire = Response(HttpsRecord(list));
        int at = IndexOf(wire, list);

        Assert.Equal(2, EchConfigNeutralizer.Neutralize(wire, 0, wire.Length));

        Assert.Equal(
            new byte[] { 0, 18, 0x0A, 0x0A, 0, 2, 0xAA, 0xBB, 0x12, 0x34, 0, 2, 0xCC, 0xDD, 0x0A, 0x0A, 0, 2, 0xEE, 0xFF },
            wire[at..(at + list.Length)]);
    }

    [Theory]
    [InlineData(DnsMessageBuilder.TypeHttps)]
    [InlineData(DnsMessageBuilder.TypeSvcb)]
    public void BothRecordTypesAreRead(int type)
    {
        byte[] wire = Response(Record((ushort)type, ServiceBinding((5, RealEchValue))));

        Assert.Equal(1, EchConfigNeutralizer.Neutralize(wire, 0, wire.Length));
    }

    [Fact]
    public void ARecordWithoutEchIsUntouched() => AssertUntouched(Response(HttpsRecord(ech: null)));

    [Fact]
    public void AQueryIsUntouched() => AssertUntouched(Message(0x0100, HttpsRecord(RealEchValue)));

    [Fact]
    public void AnEchParameterOfAnotherRecordTypeIsUntouched()
        => AssertUntouched(Response(Record(TypeA, ServiceBinding((5, RealEchValue)))));

    [Fact]
    public void AListWhoseLengthDisagreesWithTheParameterIsUntouched()
    {
        byte[] list = (byte[])RealEchValue.Clone();
        list[1]++;

        AssertUntouched(Response(HttpsRecord(list)));
    }

    [Fact]
    public void AnUncompressedOwnerNameIsRead()
    {
        byte[] wire = Response(HttpsRecord(RealEchValue, Name("www.example.com")));

        Assert.Equal(1, EchConfigNeutralizer.Neutralize(wire, 0, wire.Length));
    }

    [Fact]
    public void ARecordAfterACnameIsRead()
    {
        byte[] wire = Response(
            Record(TypeCname, Name("edge.example.net")),
            HttpsRecord(RealEchValue, Name("edge.example.net")));

        Assert.Equal(1, EchConfigNeutralizer.Neutralize(wire, 0, wire.Length));
    }

    [Fact]
    public void AMessageInsideALargerBufferIsReadFromItsOffset()
    {
        byte[] wire = Response(HttpsRecord(RealEchValue));
        byte[] buffer = Guarded(wire, 40);

        Assert.Equal(1, EchConfigNeutralizer.Neutralize(buffer, 40, wire.Length));

        AssertGuardsIntact(buffer, 40, wire.Length);
    }

    [Theory]
    [InlineData(-1, 20)]
    [InlineData(0, -1)]
    [InlineData(10, 100)]
    [InlineData(int.MaxValue, 20)]
    public void ASpanOutsideTheBufferIsRefused(int offset, int length)
        => Assert.Equal(0, EchConfigNeutralizer.Neutralize(new byte[64], offset, length));

    [Fact]
    public void EveryTruncationStaysInsideItsSpan()
    {
        byte[] wire = Response(HttpsRecord(RealEchValue));

        for (int length = 0; length < wire.Length; length++)
        {
            byte[] buffer = Guarded(wire, 8);

            // The record is cut, so it is not read at all.
            Assert.Equal(0, EchConfigNeutralizer.Neutralize(buffer, 8, length));
            Assert.Equal(Guarded(wire, 8), buffer);
        }
    }

    [Fact]
    public void RandomDamageNeverThrowsAndNeverWritesOutsideTheSpan()
    {
        byte[] clean = Response(Record(TypeCname, Name("edge.example.net")), HttpsRecord(RealEchValue));
        var random = new Random(20261226);

        for (int round = 0; round < 20000; round++)
        {
            byte[] wire = (byte[])clean.Clone();
            // Half the rounds are noise through and through, half a real message with a few bytes off.
            if (round % 2 == 0) random.NextBytes(wire.AsSpan(2));
            else
                for (int i = random.Next(1, 6); i > 0; i--) wire[random.Next(wire.Length)] = (byte)random.Next(256);
            byte[] buffer = Guarded(wire, 16);

            EchConfigNeutralizer.Neutralize(buffer, 16, wire.Length);

            AssertGuardsIntact(buffer, 16, wire.Length);
        }
    }

    private static void AssertUntouched(byte[] wire)
    {
        byte[] before = (byte[])wire.Clone();

        Assert.Equal(0, EchConfigNeutralizer.Neutralize(wire, 0, wire.Length));

        Assert.Equal(before, wire);
    }

    private static byte[] Guarded(byte[] wire, int margin)
    {
        byte[] buffer = new byte[wire.Length + margin * 2];
        Array.Fill(buffer, Guard);
        wire.CopyTo(buffer, margin);
        return buffer;
    }

    private static void AssertGuardsIntact(byte[] buffer, int offset, int length)
    {
        Assert.All(buffer[..offset], b => Assert.Equal(Guard, b));
        Assert.All(buffer[(offset + length)..], b => Assert.Equal(Guard, b));
    }
}
