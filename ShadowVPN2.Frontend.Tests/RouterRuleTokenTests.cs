using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Frontend.Components.Router;
using Xunit;

namespace ShadowVPN2.Frontend.Tests;

public sealed class RouterRuleTokenTests {
    [Fact]
    public void Parses_and_normalizes_supported_tags_and_paste_separators() {
        var result =
            RouterRuleTokens.Parse(
                "domain:example.com, suffix:.example.org\ncidr:2001:db8::/32\nport:443, port:8000-8100");
        Assert.Equal(["domain:example.com", "suffix:example.org", "cidr:2001:db8::/32", "port:443", "port:8000-8100"],
            result.Select(token => token.Text));
        Assert.All(result, token => Assert.True(token.IsValid));
    }

    [Fact]
    public void Preserves_invalid_tokens_and_deduplicates_case_insensitively() {
        var result = RouterRuleTokens.Parse("domain:example.com, DOMAIN:EXAMPLE.COM, port:80-20, nope:value");
        Assert.Equal(3, result.Count);
        Assert.Equal("domain:example.com", result[0].Text);
        Assert.False(result[1].IsValid);
        Assert.False(result[2].IsValid);
    }

    [Fact]
    public void Suggestion_filter_ranks_ruleset_prefix_matches_and_lists_prefixes() {
        var sets = new[] {
            new RouterRuleSet { Name = "geoip-us", Source = RouterRuleSetSource.GeoIpCatalog },
            new RouterRuleSet { Name = "custom-us", Source = RouterRuleSetSource.CustomUrl }
        };
        var matches = RouterRuleTokens.Suggest("ruleset:us", sets);
        Assert.Equal(["ruleset:custom-us", "ruleset:geoip-us"], matches.Select(item => item.Text));
        Assert.Equal("domain:", RouterRuleTokens.Suggest("dom", sets)[0].Text);
    }

    [Fact]
    public void Parses_domain_list_community_comments_attributes_and_aliases() {
        var result =
            RouterRuleTokens.Parse(
                "# ignored\nfull:example.com @ads\ndomain:example.org # trailing\nkeyword:tracker\ninclude:other");

        Assert.Contains(result, token => token.Kind == "domain" && token.Value == "example.com" && token.IsValid);
        Assert.Contains(result, token => token.Kind == "domain" && token.Value == "example.org" && token.IsValid);
        Assert.Contains(result, token => token.Kind == "keyword" && token.Value == "tracker" && token.IsValid);
        Assert.Contains(result, token => token.Kind == "attribute" && !token.IsValid);
        Assert.Contains(result, token => token.Kind == "include" && !token.IsValid);
        Assert.DoesNotContain(result, token => token.Value.Contains("ignored", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Parses_sing_box_protocol_inbound_auth_and_domain_regex_conditions() {
        var result = RouterRuleTokens.Parse("proto:tls, inbound:router-in, auth:alice, regexp:^stun\\\\..+");

        Assert.All(result, AssertValid);
        Assert.Equal(["proto", "inbound", "auth", "regexp"], result.Select(token => token.Kind));

        static void AssertValid(RouterRuleToken token) {
            Assert.True(token.IsValid, token.Error);
        }
    }
}