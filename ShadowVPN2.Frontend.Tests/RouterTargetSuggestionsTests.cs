using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Frontend.Components.Router;
using Xunit;

namespace ShadowVPN2.Frontend.Tests;

public sealed class RouterTargetSuggestionsTests {
    [Fact]
    public void Active_line_ranks_prefix_and_reports_source_conflicts() {
        var winner = new RouterRuleSetSource { Name = "Preferred" };
        var other = new RouterRuleSetSource { Name = "Catalog" };
        RouterRuleSetResolvedTag[] entries = [
            new(winner, new RouterRuleSetTag { Tag = "geoip:ru" }),
            new(winner, new RouterRuleSetTag { Tag = "geosite:geoip-list" }),
            new(other, new RouterRuleSetTag { Tag = "geoip:ru" }, winner.Id, winner.Name),
            new(other, new RouterRuleSetTag { Tag = "local-list" })
        ];
        var matches = RouterTargetSuggestions.Find(" geoip # comment", entries);
        Assert.Equal(["geoip:ru", "geosite:geoip-list"], matches.Select(item => item.Text));
        Assert.Equal("Preferred · overrides Catalog", matches[0].Description);
        Assert.Equal("ruleset:local-list", Assert.Single(RouterTargetSuggestions.Find("local", entries)).Text);
        Assert.Equal("full:", Assert.Single(RouterTargetSuggestions.Find("fu", entries)).Text);
        Assert.Empty(RouterTargetSuggestions.Find("# geoip", entries));
    }

    [Fact]
    public void Blank_line_suggests_prefixes_before_examples_and_catalog_tags() {
        RouterRuleSetResolvedTag[] entries =
            [new(new RouterRuleSetSource { Name = "Catalog" }, new RouterRuleSetTag { Tag = "geoip:ru" })];
        var suggestions = RouterTargetSuggestions.Find("  ", entries).Select(item => item.Text).ToArray();

        Assert.Equal([
            "domain:", "suffix:", "full:", "ip:", "cidr:", "keyword:", "regexp:", "ruleset:",
            "example.com", "192.0.2.1", "192.0.2.0/24", "geoip:ru"
        ], suggestions);
        Assert.All(suggestions.Skip(8).Take(3), example => Assert.Empty(RouterRuleTargetParser.Parse(example).Errors));
        Assert.Equal("ip:", RouterTargetSuggestions.Find("i", entries)[0].Text);
    }

    [Theory]
    [InlineData("DoMaIn:example.com")]
    [InlineData("suffix:example.com")]
    [InlineData("full:example.com")]
    [InlineData("keyword:example.com")]
    [InlineData("regexp:example.com")]
    [InlineData("cidr:example.com")]
    [InlineData("ip:example.com")]
    [InlineData("ruleset:example.com")]
    [InlineData("example.com")]
    public void Completion_round_trips_as_a_rule_set_reference(string tag) {
        RouterRuleSetResolvedTag[] entries =
            [new(new RouterRuleSetSource { Name = "Catalog" }, new RouterRuleSetTag { Tag = tag })];

        foreach (var query in new[] { "example", "ruleset:example" }) {
            var completion = Assert.Single(RouterTargetSuggestions.Find(query, entries));
            Assert.Equal($"ruleset:{tag}", completion.Text);

            var parsed =
                RouterRuleTargetParser.Parse(
                    $"# Routing targets\n  {completion.Text} # Keep this comment\nfull:other.example.com");
            Assert.Empty(parsed.Errors);
            Assert.Equal(tag, Assert.Single(parsed.RuleSetReferences).Tag);
            Assert.Equal("other.example.com", Assert.Single(parsed.Domains));
            Assert.Empty(parsed.DomainSuffixes);
        }
    }

    [Fact]
    public void Prebuilt_attributes_only_suggest_positive_variants() {
        RouterRuleSetResolvedTag[] entries = [
            new(new RouterRuleSetSource { Name = "SRS catalog" }, new RouterRuleSetTag {
                Tag = "geosite:apple", Attributes = ["cn"], SupportsPrebuiltAttributes = true
            }),
            new(new RouterRuleSetSource { Name = "GeoSite DAT" }, new RouterRuleSetTag {
                Tag = "geosite:google", Attributes = ["cn"], SupportsAttributes = true
            })
        ];

        Assert.Equal("geosite:apple@cn", Assert.Single(RouterTargetSuggestions.Find("geosite:apple@", entries)).Text);
        Assert.Empty(RouterTargetSuggestions.Find("geosite:apple@!", entries));
        Assert.Equal("geosite:google@!cn",
            Assert.Single(RouterTargetSuggestions.Find("geosite:google@!", entries)).Text);
    }
}