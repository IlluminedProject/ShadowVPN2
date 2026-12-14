using System.Text.Json;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.WarpScout;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class WarpScoutOutputTests {
    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("terminal diagnostic")]
    [InlineData("{\"event\":")]
    [InlineData("[]")]
    [InlineData("{\"event\":\"future-event\"}")]
    [InlineData("{\"event\":\"progress\",\"phase\":\"tunnels\",\"done\":\"1\",\"total\":2}")]
    [InlineData("{\"event\":\"progress\",\"phase\":\"tunnels\",\"done\":3,\"total\":2}")]
    [InlineData("{\"event\":\"progress\",\"phase\":\"secret-output\",\"done\":1,\"total\":2}")]
    [InlineData("{\"event\":\"endpoint\",\"endpoint\":{\"ip\":\"198.51.100.2\",\"port\":65536}}")]
    [InlineData("{\"event\":\"endpoint\",\"endpoint\":{\"ip\":\"secret-output\",\"port\":2408}}")]
    [InlineData("{\"event\":\"done\",\"result\":{\"version\":2,\"working\":[],\"torn\":[]}}")]
    public void Malformed_scan_lines_do_not_replace_progress_or_results(string line) {
        Assert.Null(WarpScoutOutput.ParseScanLine(line.AsMemory()));
    }

    [Fact]
    public void Scan_events_use_measured_tunnel_metrics_and_include_torn_endpoints() {
        var progress =
            WarpScoutOutput.ParseScanLine("""{"event":"progress","phase":"tunnels","done":1,"total":2}""".AsMemory());
        Assert.Equal(new WarpScanEvent("tunnels", 1, 2), progress);

        var endpoint = WarpScoutOutput.ParseScanLine("""
                                                     {"event":"endpoint","endpoint":{"ip":"2001:db8::2","port":443,"node":"FRA","node_country":"DE","seen_as":"GB",
                                                       "ping_ms":2,"tun_ping_ms":19.25,"loss_pct":12.5,"measured":true,"torn":false}}
                                                     """.AsMemory());
        Assert.Equal(new WarpScanEndpoint("2001:db8::2", 443, "DE", "FRA", 12.5, 19.25, false), endpoint?.Endpoint);

        var done = WarpScoutOutput.ParseScanLine("""
                                                 {"event":"done","result":{"version":1,"total":4,
                                                   "picks":[{"ip":"198.51.100.3","port":443}],
                                                   "working":[null,{"ip":"198.51.100.3","port":443,"ping_ms":2,"measured":false,"loss_pct":0}],
                                                   "torn":[{"ip":"198.51.100.4","port":443,"measured":true,"loss_pct":80}]}}
                                                 """.AsMemory());
        Assert.Collection(done!.FinalEndpoints!,
            item => Assert.Equal(new WarpScanEndpoint("198.51.100.3", 443, null, null, null, null, false), item),
            item => Assert.Equal(new WarpScanEndpoint("198.51.100.4", 443, null, null, 80, null, true), item));
    }

    [Theory]
    [InlineData("""{"event":"error","error":"private-key-output"}""")]
    [InlineData(
        """{"event":"endpoint","endpoint":{"ip":"198.51.100.2","port":2408,"node":"private-key-output","node_city":"private-key-output"}}""")]
    public void Scan_event_never_returns_raw_error_or_unstructured_metadata(string line) {
        var update = WarpScoutOutput.ParseScanLine(line.AsMemory());
        Assert.NotNull(update);
        Assert.DoesNotContain("private-key-output", JsonSerializer.Serialize(update));
    }

    [Theory]
    [InlineData("./warpscout scan -proto awg -jc 4 -jmin 16 -jmax 50", WarpScoutOutput.DefaultI1)]
    [InlineData("warpscout.exe scan -proto awg -jc 4 -jmin 16 -jmax 50 -i1 none", "")]
    [InlineData("./warpscout scan -proto awg -jc 4 -jmin 16 -jmax 50 -i1 \"<r 2><b 0x0123>\"", "<r 2><b 0x0123>")]
    public void Find_junk_decodes_explicit_disabled_and_default_i1(string line, string i1) {
        var result = WarpScoutOutput.ParseFindLine(line, WarpScanOperation.FindJunk, "awg")?.BestAmneziaWg;
        Assert.NotNull(result);
        Assert.Equal(4u, result.Jc);
        Assert.Equal(16u, result.Jmin);
        Assert.Equal(50u, result.Jmax);
        Assert.Equal(i1, result.I1);
    }

    [Theory]
    [InlineData("./warpscout scan -proto masque-h2", "masque-h2", WarpScoutOutput.DefaultServerName)]
    [InlineData("./warpscout scan -proto masque -masque-sni www.google.com", "masque", "www.google.com")]
    [InlineData("./warpscout scan -proto masque -masque-sni www.google.com", "masque-h2", null)]
    [InlineData("./warpscout scan -proto masque -masque-sni secret-output.local", "masque", null)]
    [InlineData("./warpscout scan -proto masque -masque-sni www.google.com -account secret-output", "masque", null)]
    public void Find_sni_only_returns_a_candidate_for_the_requested_protocol(string line, string protocol,
        string? result) {
        Assert.Equal(result, WarpScoutOutput.ParseFindLine(line, WarpScanOperation.FindSni, protocol)?.BestServerName);
    }

    [Theory]
    [InlineData("./warpscout scan -proto awg -jc 4 -jmin 51 -jmax 50")]
    [InlineData("./warpscout scan -proto awg -jc 0 -jmin 16 -jmax 50")]
    [InlineData("./warpscout scan -proto awg -jc 4 -jmin 16 -jmax 50 -i1 \"private-key-output\"")]
    public void Find_junk_rejects_invalid_or_unstructured_output(string line) {
        Assert.Null(WarpScoutOutput.ParseFindLine(line, WarpScanOperation.FindJunk, "awg"));
    }
}