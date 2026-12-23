using System.Net;
using System.Text;
using System.Text.Json;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterRuleSetSourcePreparerTests {
    [Fact]
    public async Task GeoSite_filters_attributes_and_writes_source_json() {
        var fixture = Message(1, Text(1, "GOOGLE"),
            Message(2, [8, 2], Text(2, "example.cn"), Message(3, Text(1, "cn"), [16, 1])),
            Message(2, [8, 3], Text(2, "example.com")));
        var rules = await PrepareAsync(fixture, RouterRuleSetSourceFormat.V2RayGeoSiteDat, "geosite",
            async prepared => {
                var tag = Assert.Single(prepared.Tags);
                Assert.Equal("geosite:google", tag.Tag);
                Assert.True(tag.SupportsAttributes);
                Assert.Equal(["cn"], tag.Attributes);
                return new[] {
                    await ReadRuleAsync(prepared, "geosite:google@cn"),
                    await ReadRuleAsync(prepared, "geosite:google@!cn")
                };
            });
        Assert.Equal("example.cn", rules[0].GetProperty("domain_suffix")[0].GetString());
        Assert.False(rules[0].TryGetProperty("domain", out _));
        Assert.Equal("example.com", rules[1].GetProperty("domain")[0].GetString());
        Assert.False(rules[1].TryGetProperty("domain_suffix", out _));
    }

    [Fact]
    public async Task GeoIp_writes_ipv4_and_ipv6_cidrs() {
        var fixture = Message(1, Text(1, "TEST"),
            Message(2, Field(1, IPAddress.Parse("192.0.2.0").GetAddressBytes()), [16, 24]),
            Message(2, Field(1, IPAddress.Parse("2001:db8::").GetAddressBytes()), [16, 32]));
        var rule = await PrepareAsync(fixture, RouterRuleSetSourceFormat.V2RayGeoIpDat, "geoip", async prepared => {
            Assert.False(Assert.Single(prepared.Tags).SupportsAttributes);
            return await ReadRuleAsync(prepared, "geoip:test");
        });
        Assert.Equal(["192.0.2.0/24", "2001:db8::/32"],
            rule.GetProperty("ip_cidr").EnumerateArray().Select(x => x.GetString()));
    }

    [Fact]
    public async Task GeoSite_preserves_Go_regex_and_emits_a_never_match_rule_for_an_empty_selection() {
        const string pattern = @"^\p{Han}#\s+$";
        var fixture = Message(1, Text(1, "TEST"),
            Message(2, [8, 1], Text(2, pattern), Message(3, Text(1, "cn"), [16, 1])));
        var rule = await PrepareAsync(fixture, RouterRuleSetSourceFormat.V2RayGeoSiteDat, "geosite", async prepared => {
            var empty = await ReadRuleAsync(prepared, "geosite:test@!cn");
            Assert.Equal(@"a\A", empty.GetProperty("domain_regex").EnumerateArray().Single().GetString());
            return await ReadRuleAsync(prepared, "geosite:test@cn");
        });
        Assert.Equal(pattern, rule.GetProperty("domain_regex")[0].GetString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GeoIp_rejects_empty_categories_regardless_of_inversion(bool invert) {
        var fixture = Message(1, Text(1, "EMPTY"), [24, invert ? (byte)1 : (byte)0]);
        await PrepareAsync(fixture, RouterRuleSetSourceFormat.V2RayGeoIpDat, "geoip", async prepared =>
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                prepared.CompileAsync("geoip:empty", CancellationToken.None)));
    }

    [Fact]
    public async Task Catalog_walks_only_the_selected_subtree_and_downloads_the_selected_attribute() {
        var requested = new List<string>();
        await WithCatalogAsync(uri => {
            requested.Add(uri.AbsoluteUri);
            return Uri.UnescapeDataString(uri.AbsoluteUri) switch {
                "https://api.github.com/repos/owner/repo/git/trees/main" => Encoding.UTF8.GetBytes("""
                    {"tree":[{"type":"tree","path":"geo","sha":"geo-tree"},{"type":"tree","path":"unrelated","sha":"skip"}]}
                    """),
                "https://api.github.com/repos/owner/repo/git/trees/geo-tree" => Encoding.UTF8.GetBytes("""
                    {"tree":[{"type":"tree","path":"site","sha":"site-tree"},{"type":"tree","path":"ip","sha":"skip"}]}
                    """),
                "https://api.github.com/repos/owner/repo/git/trees/site-tree?recursive=1" => Encoding.UTF8.GetBytes("""
                    {"tree":[{"type":"blob","path":"Example.srs"},{"type":"blob","path":"nested/example@CN.srs"},{"type":"blob","path":"nested/example@!CN.srs"}]}
                    """),
                "https://raw.githubusercontent.com/owner/repo/main/geo/site/nested/example@CN.srs" =>
                    "SRSx"u8.ToArray(),
                _ => throw new InvalidOperationException($"Unexpected catalog request: {uri}")
            };
        }, async (preparer, source, directory) => {
            var prepared = await preparer.PrepareAsync(source, directory, CancellationToken.None);
            Assert.Equal(3, requested.Count);
            var tag = Assert.Single(prepared.Tags);
            Assert.Equal("geosite:Example", tag.Tag);
            Assert.False(tag.SupportsAttributes);
            Assert.True(tag.SupportsPrebuiltAttributes);
            Assert.Equal(["CN"], tag.Attributes);
            var artifact = await prepared.CompileAsync("geosite:Example@CN", CancellationToken.None);
            Assert.Equal(RouterRuleSetFormat.Binary, artifact.Format);
            Assert.Equal(4, requested.Count);
        });
    }

    [Theory]
    [InlineData(false, "not found")]
    [InlineData(true, "incomplete")]
    public async Task Catalog_reports_missing_folder_or_truncated_subtree(bool folderExists, string message) {
        await WithCatalogAsync(uri => uri.PathAndQuery switch {
            "/repos/owner/repo/git/trees/main" => """{"tree":[{"type":"tree","path":"geo","sha":"geo-tree"}]}"""u8
                .ToArray(),
            "/repos/owner/repo/git/trees/geo-tree" => folderExists
                ? """{"tree":[{"type":"tree","path":"site","sha":"site-tree"}]}"""u8.ToArray()
                : """{"tree":[]}"""u8.ToArray(),
            "/repos/owner/repo/git/trees/site-tree?recursive=1" => """{"truncated":true,"tree":[]}"""u8.ToArray(),
            _ => throw new InvalidOperationException($"Unexpected catalog request: {uri}")
        }, async (preparer, source, directory) => {
            var exception = await Assert.ThrowsAsync<RouterRuleSetSynchronizationException>(() =>
                preparer.PrepareAsync(source, directory, CancellationToken.None));
            Assert.Contains(message, exception.Message);
        });
    }

    private static async Task WithCatalogAsync(Func<Uri, byte[]> fixture,
        Func<RouterRuleSetSourcePreparer, RouterRuleSetSource, string, Task> read) {
        var directory = Directory.CreateTempSubdirectory();
        try {
            var source = new RouterRuleSetSource {
                Url = "https://github.com/owner/repo/tree/main/geo/site",
                Format = RouterRuleSetSourceFormat.GitHubSrsCatalog,
                TagPrefix = "geosite"
            };
            await read(new RouterRuleSetSourcePreparer(new FixtureClientFactory(fixture), new RecordingCli()), source,
                directory.FullName);
        }
        finally { directory.Delete(true); }
    }

    [Fact]
    public async Task Text_source_compiles_domain_suffixes_with_stray_opening_quotes() {
        var fixture = Encoding.UTF8.GetBytes("\"certr.ru\n\"med-brat.com\n\"sertifikat-med-3.org\n0-00.lordfilm0.biz");
        var rule = await PrepareAsync(fixture, RouterRuleSetSourceFormat.PlainTextList, "antifilter-domains",
            prepared => ReadRuleAsync(prepared, "antifilter-domains"));
        Assert.Equal(["certr.ru", "med-brat.com", "sertifikat-med-3.org", "0-00.lordfilm0.biz"],
            rule.GetProperty("domain_suffix").EnumerateArray().Select(x => x.GetString()));
    }

    [Fact]
    public void Plain_text_preserves_hosts_and_source_line_numbers() {
        var result = RouterPlainTextRuleSetParser.Parse(
            "# list\ndomain:example.org # suffix\nfull:exact.example\n0.0.0.0 host.example other.example\n2001:db8::1\nregexp:[");
        Assert.Equal(["example.org"], result.DomainSuffixes);
        Assert.Equal(["exact.example", "host.example", "other.example"], result.Domains);
        Assert.Equal(["2001:db8::1/128"], result.DestinationCidrs);
        var error = Assert.Single(result.Errors);
        Assert.Equal(6, error.LineNumber);
        Assert.Equal("regexp:[", error.RawLine);
    }

    private static async Task<T> PrepareAsync<T>(byte[] fixture, RouterRuleSetSourceFormat format, string prefix,
        Func<RouterPreparedRuleSetSource, Task<T>> read) {
        var directory = Directory.CreateTempSubdirectory();
        try {
            var source = new RouterRuleSetSource
                { Url = "https://example.test/fixture.dat", Format = format, TagPrefix = prefix, TagName = prefix };
            var prepared =
                await new RouterRuleSetSourcePreparer(new FixtureClientFactory(_ => fixture), new RecordingCli())
                    .PrepareAsync(source, directory.FullName, CancellationToken.None);
            return await read(prepared);
        }
        finally { directory.Delete(true); }
    }

    private static async Task<JsonElement> ReadRuleAsync(RouterPreparedRuleSetSource prepared, string tag) {
        var artifact = await prepared.CompileAsync(tag, CancellationToken.None);
        using var json = JsonDocument.Parse(await File.ReadAllBytesAsync(artifact.Path + ".json"));
        return json.RootElement.GetProperty("rules")[0].Clone();
    }

    private static byte[] Text(byte field, string value) {
        return Field(field, Encoding.UTF8.GetBytes(value));
    }

    private static byte[] Field(byte field, byte[] bytes) {
        return [(byte)((field << 3) | 2), checked((byte)bytes.Length), .. bytes];
    }

    private static byte[] Message(byte field, params byte[][] fields) {
        return Field(field, fields.SelectMany(value => value).ToArray());
    }

    private sealed class RecordingCli : IRouterRuleSetCli {
        public Task DecompileAsync(string input, string output, CancellationToken token) {
            return Task.CompletedTask;
        }

        public Task ConvertAdGuardAsync(string input, string output, CancellationToken token) {
            throw new NotSupportedException();
        }

        public async Task CompileAsync(string input, string output, CancellationToken token) {
            File.Copy(input, output + ".json");
            await File.WriteAllBytesAsync(output, "SRSx"u8.ToArray(), token);
        }
    }

    private sealed class FixtureClientFactory(Func<Uri, byte[]> fixture) : IHttpClientFactory {
        public HttpClient CreateClient(string name) {
            return new HttpClient(new FixtureHandler(fixture));
        }
    }

    private sealed class FixtureHandler(Func<Uri, byte[]> fixture) : HttpMessageHandler {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new ByteArrayContent(fixture(request.RequestUri!)) });
        }
    }
}