using ShadowVPN2.Contracts.Routing;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterRuleSetTagResolverTests {
    [Fact]
    public void Resolves_enabled_sources_in_priority_order_and_preserves_shadowed_providers() {
        var disabled = Source("Disabled", RouterRuleSetSourceFormat.GitHubSrsCatalog);
        disabled.Enabled = false;
        var inline = Source("Inline", RouterRuleSetSourceFormat.PlainTextList);
        inline.Kind = RouterRuleSetSourceKind.Inline;
        inline.TagName = "GeoSite:YouTube";
        var catalog = Source("Catalog", RouterRuleSetSourceFormat.GitHubSrsCatalog);
        var geoSite = Source("GeoSite", RouterRuleSetSourceFormat.V2RayGeoSiteDat);
        var index = new RouterRuleSetIndexResponse {
            Sources = [
                Status(geoSite, Tag("geosite:youtube", "cn"), Tag("geosite:google", "CN")),
                Status(disabled, Tag("geosite:youtube")),
                Status(inline, Tag("old-inline-tag")),
                Status(catalog, Tag("geosite:youtube"), Tag("geosite:other"))
            ]
        };

        var entries = RouterRuleSetTagResolver.Resolve([disabled, inline, catalog, geoSite], index);
        var shadowed = entries.Where(entry => entry.ShadowedBySourceId != null).ToArray();
        Assert.Equal([catalog.Id, geoSite.Id], shadowed.Select(entry => entry.Source.Id));
        Assert.All(shadowed, entry => {
            Assert.Equal(inline.Id, entry.ShadowedBySourceId);
            Assert.Equal("Inline", entry.ShadowedBySourceName);
        });

        var required = RouterRuleSetTagResolver.ResolveRequired(entries, RouterRuleTargetParser.Parse(
            "geosite:google@!cn\ngeosite:other\ngeosite:youtube").RuleSetReferences);
        Assert.Equal(["GeoSite:YouTube", "geosite:other", "geosite:google@!CN"], required.Keys);

        Assert.False(RouterRuleSetTagResolver.TryResolve(entries, "geosite:youtube@cn", out _, out _, out var error));
        Assert.Contains("Inline", error);
        Assert.Contains("does not support attributes", error);
    }

    [Fact]
    public void Changed_url_drops_the_stale_index_and_lets_the_next_source_win() {
        var first = Source("First", RouterRuleSetSourceFormat.GitHubSrsCatalog);
        first.Url = "https://github.com/example/first";
        var second = Source("Second", RouterRuleSetSourceFormat.GitHubSrsCatalog);
        var index = new RouterRuleSetIndexResponse
            { Sources = [Status(first, Tag("geo:video")), Status(second, Tag("geo:video"))] };

        first.Url = "https://github.com/example/updated";
        var entry = Assert.Single(RouterRuleSetTagResolver.Resolve([first, second], index));
        Assert.Equal(second.Id, entry.Source.Id);
        Assert.Null(entry.ShadowedBySourceId);
    }

    [Fact]
    public void Prebuilt_attributes_resolve_by_name_but_cannot_be_inverted() {
        var catalog = Source("Catalog", RouterRuleSetSourceFormat.GitHubSrsCatalog);
        var tag = new RouterRuleSetTag { Tag = "geo:video", Attributes = ["CN"], SupportsPrebuiltAttributes = true };
        var entries = RouterRuleSetTagResolver.Resolve([catalog],
            new RouterRuleSetIndexResponse { Sources = [Status(catalog, tag)] });

        Assert.True(RouterRuleSetTagResolver.TryResolve(entries, "GEO:VIDEO@cn", out var canonical, out _, out _));
        Assert.Equal("geo:video@CN", canonical);
        Assert.False(RouterRuleSetTagResolver.TryResolve(entries, "geo:video@!cn", out _, out _, out var error));
        Assert.Contains("cannot invert", error);
        Assert.False(RouterRuleSetTagResolver.TryResolve(entries, "geo:video@jp", out _, out _, out error));
        Assert.Contains("has no attribute 'jp'", error);
    }

    private static RouterRuleSetSource Source(string name, RouterRuleSetSourceFormat format) {
        return new RouterRuleSetSource { Id = Guid.NewGuid(), Name = name, Format = format };
    }

    private static RouterRuleSetSourceStatus Status(RouterRuleSetSource source, params RouterRuleSetTag[] tags) {
        return new RouterRuleSetSourceStatus
            { SourceId = source.Id, Fingerprint = RouterRuleSetSourceFingerprint.Compute(source), Tags = tags };
    }

    private static RouterRuleSetTag Tag(string tag, params string[] attributes) {
        return new RouterRuleSetTag
            { Tag = tag, SupportsAttributes = attributes.Length != 0, Attributes = [.. attributes] };
    }
}