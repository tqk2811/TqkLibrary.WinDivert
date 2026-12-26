using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging.Abstractions;
using TqkLibrary.WinDivert.Flow;
using TqkLibrary.WinDivert.Flow.Interfaces;
using TqkLibrary.WinDivert.Native.Enums;
using TqkLibrary.WinDivert.Native.Interfaces;
using TqkLibrary.WinDivert.Pipeline;
using TqkLibrary.WinDivert.Pipeline.Enums;
using TqkLibrary.WinDivert.Pipeline.Interfaces;
using TqkLibrary.WinDivert.Pipeline.Models;
using TqkLibrary.WinDivert.Redirect;
using TqkLibrary.WinDivert.Redirect.Enums;
using TqkLibrary.WinDivert.SecureDns;
using Xunit;
using static TqkLibrary.WinDivert.Tests.DnsMessageBuilder;

namespace TqkLibrary.WinDivert.Tests;

/// <summary>
/// The ECH option reaches the driver: inbound DNS is captured for it without DNS sniffing, and
/// both redirect pipelines rewrite it. Driver, tracker and pumps are fakes; only the loopback
/// relay sockets are real.
/// </summary>
public class ProcessRedirectorEchStripTests
{
    [Theory]
    [InlineData(RedirectProtocol.Tcp)]
    [InlineData(RedirectProtocol.Tcp | RedirectProtocol.Udp)]
    public void TheOptionCapturesDnsAnswersAndRewritesThemInEveryRedirectPipeline(RedirectProtocol protocols)
    {
        var driver = new RecordingDriver();
        using ProcessRedirector redirector = Start(driver, protocols, _ => true);

        List<(string Filter, PacketDelegate Pipeline)> answers = driver.Pumps
            .Where(p => CapturesDnsAnswers(p.Filter)).ToList();

        Assert.Equal(System.Net.Sockets.Socket.OSSupportsIPv6 ? 2 : 1, answers.Count);
        foreach ((_, PacketDelegate pipeline) in answers)
        {
            PacketContext ctx = DnsEchStripMiddlewareTests.Answer(Response(HttpsRecord(RealEchValue)));
            pipeline(ctx);
            Assert.Equal(PacketDisposition.Modified, ctx.Disposition);
        }
    }

    [Fact]
    public void WithoutTheOptionNoDnsAnswerIsCaptured()
    {
        var driver = new RecordingDriver();
        using ProcessRedirector redirector = Start(driver, RedirectProtocol.Tcp | RedirectProtocol.Udp, strip: null);

        Assert.DoesNotContain(driver.Pumps, p => CapturesDnsAnswers(p.Filter));
    }

    // The whole number: a relay leg names an ephemeral port, which may well start with 53.
    private static bool CapturesDnsAnswers(string filter) => Regex.IsMatch(filter, @"udp\.SrcPort == 53(?!\d)");

    private static ProcessRedirector Start(RecordingDriver driver, RedirectProtocol protocols, EchStripPredicate? strip)
    {
        var options = new RedirectOptions
        {
            Protocols = protocols,
            Ipv6Mode = Ipv6Mode.Redirect,
            EnableDnsSniff = false,
            StripEch = strip,
        };
        var redirector = new ProcessRedirector(
            options, driver, driver, driver, new DnsMessageParser(),
            new DohResolverFactory(NullLoggerFactory.Instance), new ReverseDnsTable(),
            new DnsCacheLookup(), NullLoggerFactory.Instance);
        redirector.Start();
        return redirector;
    }

    private sealed class RecordingDriver : IWinDivertHandleFactory, ISocketTrackerFactory, IPacketPumpFactory
    {
        public List<(string Filter, PacketDelegate Pipeline)> Pumps { get; } = new();

        public IWinDivertHandle Open(string filter, WinDivertLayer layer, short priority, WinDivertOpenFlags flags)
            => new FakeWinDivertHandle(filter, layer);

        public ISocketTracker Create(uint processId, short socketPriority, Func<uint, bool?>? shouldTrackProcess)
            => new NatRedirectHeldSynTests.FakeTracker();

        public IPacketPump Create(string name, IWinDivertHandle handle, PacketDelegate pipeline)
        {
            Pumps.Add((((FakeWinDivertHandle)handle).Filter, pipeline));
            return new IdlePump(name, handle);
        }
    }

    private sealed class IdlePump : IPacketPump
    {
        private readonly IWinDivertHandle _handle;

        public IdlePump(string name, IWinDivertHandle handle)
        {
            Name = name;
            _handle = handle;
        }

        public string Name { get; }
        public event Action<PumpStop>? Stopped { add { } remove { } }
        public void Start() { }
        public bool Inject(byte[] buffer, int length, in Native.Models.WinDivertAddress addr) => true;
        public void Dispose() => _handle.Dispose();
    }
}
