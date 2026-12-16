using System.Net;
using System.Text;
using System.Text.Json;
using AwesomeAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterRuleSetSynchronizerTests {
    [Fact]
    public void Catalog_parser_keeps_exact_names_and_only_direct_binary_files() {
        using var tree = JsonDocument.Parse("""
                                            {"tree":[
                                              {"path":"geo/geosite/ads.srs","type":"blob"},
                                              {"path":"geo/geosite/app@!cn.srs","type":"blob"},
                                              {"path":"geo/geosite/name-with-dash.srs","type":"blob"},
                                              {"path":"geo/geosite/nested/ignored.srs","type":"blob"},
                                              {"path":"geo/geosite/source.json","type":"blob"},
                                              {"path":"geo/geoip/us.srs","type":"blob"}
                                            ]}
                                            """);

        var names = RouterRuleSetSynchronizer.ParseCatalogEntries(tree, RouterRuleSetSource.GeoSiteCatalog,
            "geo/geosite/").Select(entry => entry.Name).ToArray();

        names.Should().Equal("ads", "app@!cn", "name-with-dash");
    }

    [Fact]
    public async Task Catalog_is_loaded_from_disk_cache_without_network() {
        var directory = Path.Combine(Path.GetTempPath(), "router-catalog-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try {
            var expected = new RouterCatalogResponse {
                GeoIp = [new RouterCatalogEntry { Name = "us", Source = RouterRuleSetSource.GeoIpCatalog }],
                GeoSite = [new RouterCatalogEntry { Name = "ads", Source = RouterRuleSetSource.GeoSiteCatalog }]
            };
            await File.WriteAllTextAsync(Path.Combine(directory, "catalog.json"), JsonSerializer.Serialize(expected));
            var synchronizer = new RouterRuleSetSynchronizer(new ThrowingHttpClientFactory(),
                NullLogger<RouterRuleSetSynchronizer>.Instance);

            var actual = await synchronizer.GetCatalogAsync(directory);

            actual.GeoIp.Single().Name.Should().Be("us");
            actual.GeoSite.Single().Name.Should().Be("ads");
        }
        finally {
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task Catalog_download_uses_category_subtrees_without_truncated_root_tree() {
        var directory = Path.Combine(Path.GetTempPath(), "router-catalog-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try {
            var handler = new RedirectMessageHandler(
                JsonResponse("""{"tree":[{"path":"geo","type":"tree","sha":"geo-sha"}]}"""),
                JsonResponse(
                    """{"tree":[{"path":"geoip","type":"tree","sha":"ip-sha"},{"path":"geosite","type":"tree","sha":"site-sha"}]}"""),
                JsonResponse("""{"tree":[{"path":"us.srs","type":"blob"},{"path":"!private@.srs","type":"blob"}]}"""),
                JsonResponse("""{"tree":[{"path":"category.srs","type":"blob"}]}"""));
            var synchronizer = new RouterRuleSetSynchronizer(new SingleHttpClientFactory(handler),
                NullLogger<RouterRuleSetSynchronizer>.Instance);

            var catalog = await synchronizer.GetCatalogAsync(directory, true);

            catalog.GeoIp.Select(entry => entry.Name).Should().Equal("!private@", "us");
            catalog.GeoSite.Select(entry => entry.Name).Should().Equal("category");
            handler.Requests.Should().Contain(uri => uri.EndsWith("/git/trees/ip-sha?recursive=1"));
            handler.Requests.Should().Contain(uri => uri.EndsWith("/git/trees/site-sha?recursive=1"));
        }
        finally {
            Directory.Delete(directory, true);
        }
    }

    private static HttpResponseMessage JsonResponse(string json) {
        return new HttpResponseMessage(HttpStatusCode.OK) {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
    }

    [Fact]
    public void Catalog_rule_set_uri_escapes_exact_catalog_name() {
        var ruleSet = new RouterRuleSet {
            Source = RouterRuleSetSource.GeoSiteCatalog, CatalogName = "app@!cn", Format = RouterRuleSetFormat.Binary
        };

        RouterRuleSetSynchronizer.GetUri(ruleSet).AbsoluteUri.Should().Be(
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/app%40%21cn.srs");
    }

    [Fact]
    public async Task Failed_refresh_preserves_valid_local_copy() {
        var directory = Path.Combine(Path.GetTempPath(), "router-ruleset-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var ruleSet = new RouterRuleSet {
            Name = "cached", Source = RouterRuleSetSource.GeoSiteCatalog, CatalogName = "cached",
            Format = RouterRuleSetFormat.Binary
        };
        var bytes = "SRSvalid-local-binary"u8.ToArray();
        try {
            var path = RouterRuleSetSynchronizer.GetPath(directory, ruleSet);
            await File.WriteAllBytesAsync(path, bytes);
            var synchronizer = new RouterRuleSetSynchronizer(new ThrowingHttpClientFactory(),
                NullLogger<RouterRuleSetSynchronizer>.Instance);

            var result = await synchronizer.SynchronizeAsync([ruleSet], directory, [ruleSet.Id], true);

            result.Failed.Should().Be(0);
            var writtenBytes = await File.ReadAllBytesAsync(path);
            writtenBytes.Should().Equal(bytes);
        }
        finally {
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task Invalid_used_rule_set_fails_closed_without_valid_local_copy() {
        var directory = Path.Combine(Path.GetTempPath(), "router-ruleset-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var ruleSet = new RouterRuleSet {
            Name = "bad", Source = RouterRuleSetSource.GeoSiteCatalog, CatalogName = "invalid",
            Format = RouterRuleSetFormat.Binary
        };
        try {
            var path = RouterRuleSetSynchronizer.GetPath(directory, ruleSet);
            await File.WriteAllTextAsync(path, "invalid");
            var synchronizer = new RouterRuleSetSynchronizer(new ThrowingHttpClientFactory(),
                NullLogger<RouterRuleSetSynchronizer>.Instance);

            await Assert.ThrowsAsync<HttpRequestException>(() => synchronizer.SynchronizeAsync([ruleSet], directory,
                [ruleSet.Id]));
            File.Exists(path).Should().BeFalse();
        }
        finally {
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task Redirect_to_http_is_rejected() {
        using var client = new HttpClient(new RedirectMessageHandler(
            new HttpResponseMessage(HttpStatusCode.Redirect) {
                Headers = { Location = new Uri("http://internal.example/rules.srs") }
            }));

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() =>
            RouterRuleSetSynchronizer.SendWithRedirectsAsync(client,
                new Uri("https://rules.example/start.srs"), CancellationToken.None));

        exception.Message.Should().Contain("HTTPS");
    }

    [Fact]
    public async Task Valid_https_redirect_is_followed() {
        var handler = new RedirectMessageHandler(
            new HttpResponseMessage(HttpStatusCode.TemporaryRedirect) {
                Headers = { Location = new Uri("https://cdn.example/final.srs") }
            },
            new HttpResponseMessage(HttpStatusCode.OK));
        using var client = new HttpClient(handler);

        using var response = await RouterRuleSetSynchronizer.SendWithRedirectsAsync(client,
            new Uri("https://rules.example/start.srs"), CancellationToken.None);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        handler.Requests.Should().Equal("https://rules.example/start.srs", "https://cdn.example/final.srs");
    }

    private sealed class SingleHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory {
        public HttpClient CreateClient(string name) {
            return new HttpClient(handler, false);
        }
    }

    private sealed class RedirectMessageHandler(params HttpResponseMessage[] responses) : HttpMessageHandler {
        private readonly Queue<HttpResponseMessage> _responses = new(responses);
        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            return Task.FromResult(_responses.Dequeue());
        }
    }

    private sealed class ThrowingHttpClientFactory : IHttpClientFactory {
        public HttpClient CreateClient(string name) {
            return new HttpClient(new ThrowingHttpMessageHandler());
        }
    }

    private sealed class ThrowingHttpMessageHandler : HttpMessageHandler {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) {
            throw new HttpRequestException("Network disabled in test");
        }
    }
}