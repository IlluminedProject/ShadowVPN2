using ShadowVPN2.Contracts.Routing;
using Xunit;

namespace ShadowVPN2.Contracts.Tests;

public sealed class RouterRuleTargetParserTests {
    [Fact]
    public void Maps_domain_matchers_and_deduplicates_without_folding_regex_case() {
        var result = RouterRuleTargetParser.Parse("""
                                                  # Domain rules
                                                  Example.COM.
                                                  domain:.example.com # duplicate
                                                  suffix:sub.example.com
                                                  full:example.com
                                                  =EXAMPLE.com
                                                  keyword:EXAMPLE
                                                  keyword:example
                                                  regexp:^A[.]example[.]com$
                                                  regexp:^a[.]example[.]com$
                                                  """);

        Assert.Empty(result.Errors);
        Assert.Equal(["example.com", "sub.example.com"], result.DomainSuffixes);
        Assert.Equal(["example.com"], result.Domains);
        Assert.Equal(["example"], result.DomainKeywords);
        Assert.Equal(["^A[.]example[.]com$", "^a[.]example[.]com$"], result.DomainRegexes);
    }

    [Theory]
    [InlineData(@"\Q(?=a)++\1\E", true)]
    [InlineData(@"(?U)^a+?(?-U:b+)$", true)]
    [InlineData(@"(?P<label>[[:alpha:]]+)\x{2e}\p{Greek}", true)]
    [InlineData(@"(?=a)", false)]
    [InlineData(@"(?<=a)b", false)]
    [InlineData(@"(?>a)", false)]
    [InlineData(@"(?x:a)", false)]
    [InlineData(@"(a)\1", false)]
    [InlineData(@"(?<a>b)\k<a>", false)]
    [InlineData(@"a++", false)]
    [InlineData(@"a{2,3}+", false)]
    public void Validates_go_regex_syntax_and_keeps_accepted_patterns_verbatim(string pattern, bool valid) {
        var parsed = RouterRuleTargetParser.Parse($"# note\nregexp:{pattern}");
        if (valid) {
            Assert.Empty(parsed.Errors);
            Assert.Equal(pattern, Assert.Single(parsed.DomainRegexes));
        }
        else {
            Assert.Empty(parsed.DomainRegexes);
            Assert.Equal(2, Assert.Single(parsed.Errors).LineNumber);
        }
    }

    [Theory]
    [InlineData("DoMaIn", true)]
    [InlineData("REGEXP", true)]
    [InlineData("RULESET", true)]
    [InlineData("geosite", false)]
    public void Reports_reserved_prefixes_case_insensitively(string prefix, bool expected) {
        Assert.Equal(expected, RouterRuleTargetParser.IsReservedPrefix(prefix));
    }

    [Fact]
    public void Expands_public_ipv4_and_ipv6_hosts_and_preserves_source_locations() {
        const string aliases = "2001:db8::7\tthree.example bad/name # aliases";
        var parsed =
            RouterPlainTextRuleSetParser.Parse($"# hosts\n192.0.2.9 one.example two.example\n{aliases}\n\nregexp:[");

        Assert.Equal(["one.example", "two.example", "three.example"], parsed.Domains);
        Assert.Empty(parsed.DestinationCidrs);
        Assert.Collection(parsed.Errors,
            error => Assert.Equal((3, aliases), (error.LineNumber, error.RawLine)),
            error => Assert.Equal((5, "regexp:["), (error.LineNumber, error.RawLine)));
    }

    [Fact]
    public void Normalizes_host_routes_and_preserves_cidr_prefixes() {
        var result = RouterRuleTargetParser.Parse("""
                                                  192.0.2.1
                                                  ip:192.0.2.1/32
                                                  10.0.0.0/8
                                                  2001:0db8::1
                                                  cidr:2001:db8::1/128
                                                  2001:db8::/32
                                                  """);

        Assert.Empty(result.Errors);
        Assert.Equal(["192.0.2.1/32", "10.0.0.0/8", "2001:db8::1/128", "2001:db8::/32"], result.DestinationCidrs);
        Assert.Empty(result.RuleSetTags);
    }

    [Fact]
    public void Keeps_the_first_reference_location_and_distinguishes_inverted_attributes() {
        var result = RouterRuleTargetParser.Parse("""
                                                  ruleset:custom
                                                  geo:youtube@cn
                                                  ruleset:GEO:youtube@CN
                                                  geo:youtube@!cn
                                                  """);

        Assert.Empty(result.Errors);
        Assert.Equal(["custom", "geo:youtube@cn", "geo:youtube@!cn"], result.RuleSetTags);
        Assert.Equal(new RouterRuleSetReference("geo:youtube@cn", 2, "geo:youtube@cn"), result.RuleSetReferences[1]);
    }

    [Theory]
    [InlineData("geosite:geolocation-!cn", true)]
    [InlineData("geosite:geolocation-!cn@cn", true)]
    [InlineData("geosite:geolocation-!cn@!cn", true)]
    [InlineData("geosite:geolocation-!cn@c!n", false)]
    [InlineData("geosite:geolocation-!cn@!!cn", false)]
    public void Bang_is_allowed_in_the_base_tag_but_not_the_attribute_name(string tag, bool valid) {
        var result = RouterRuleTargetParser.Parse(tag);
        if (valid) {
            Assert.Empty(result.Errors);
            Assert.Equal(tag, Assert.Single(result.RuleSetTags));
        }
        else {
            Assert.Empty(result.RuleSetTags);
            Assert.Equal(tag, Assert.Single(result.Errors).RawLine);
        }
    }

    [Fact]
    public void Reports_invalid_input_with_original_line_text_and_physical_line_numbers() {
        var result =
            RouterRuleTargetParser.Parse(
                "# comment\r\n\r\n  regexp:[ # invalid\r\nip:2001:db8::/129\r\ngeo:youtube@!\r\n");

        Assert.Collection(result.Errors,
            error => Assert.Equal((3, "  regexp:[ # invalid"), (error.LineNumber, error.RawLine)),
            error => Assert.Equal((4, "ip:2001:db8::/129"), (error.LineNumber, error.RawLine)),
            error => Assert.Equal((5, "geo:youtube@!"), (error.LineNumber, error.RawLine)));
        Assert.False(result.HasTargets);
    }
}