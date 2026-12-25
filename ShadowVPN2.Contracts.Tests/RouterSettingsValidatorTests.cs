using ShadowVPN2.Contracts.Routing;
using Xunit;

namespace ShadowVPN2.Contracts.Tests;

public sealed class RouterSettingsValidatorTests {
    private readonly RouterSettingsValidator validator = new();

    [Theory]
    [InlineData(null, false, false)]
    [InlineData(" ", false, false)]
    [InlineData(null, true, true)]
    [InlineData("{}", false, true)]
    public void External_proxy_requires_new_or_saved_outbound(string? json, bool hasSecret, bool valid) {
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Exits = [
                    new RouterExit {
                        Target = new ExternalProxyExitTarget { OutboundJson = json, HasSecret = hasSecret }
                    }
                ]
            }
        };
        Assert.Equal(valid, validator.Validate(request).IsValid);
    }

    [Fact]
    public void Accepts_duplicate_tags_with_distinct_source_ids_for_priority_resolution() {
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                RuleSetSources = [MakeInlineSource(), MakeInlineSource()],
                Rules = [new RouterRule { Name = "Video", Enabled = true, TargetsText = "geo:video" }]
            }
        };

        Assert.True(validator.Validate(request).IsValid);
        request.Router.RuleSetSources[1].Id = request.Router.RuleSetSources[0].Id;
        Assert.Contains(validator.Validate(request).Errors, error => error.PropertyName == "Router.RuleSetSources");
    }

    [Fact]
    public void Rejects_insecure_url_for_single_file_sources() {
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                RuleSetSources = [
                    new RouterRuleSetSource {
                        Name = "External", Url = "http://example.com/list.srs", TagName = "external",
                        Format = RouterRuleSetSourceFormat.SingBoxSrs
                    }
                ]
            }
        };

        Assert.Contains(validator.Validate(request).Errors,
            error => error.PropertyName == "Router.RuleSetSources[0].Url");
    }

    [Theory]
    [InlineData("https://github.com/example/repo/tree/main/lists", false)]
    [InlineData("https://example.com/lists/GeoSite.dat?version=1", false)]
    [InlineData("https://github.com/example/repo/blob/main/list.srs", true)]
    [InlineData("https://example.com/lists/unknown.dat", true)]
    public void Auto_format_requires_a_tag_name_for_single_files(string url, bool needsTagName) {
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                RuleSetSources = [new RouterRuleSetSource { Name = "Auto", Url = url }]
            }
        };

        var failures = validator.Validate(request).Errors;
        Assert.Equal(needsTagName, failures.Any(error => error.PropertyName == "Router.RuleSetSources[0].TagName"));

        var source = Assert.Single(request.Router.RuleSetSources);
        source.TagName = needsTagName ? "valid" : "hidden tag!";
        source.TagPrefix = needsTagName ? "hidden prefix!" : "valid";
        Assert.True(validator.Validate(request).IsValid);

        source.TagName = "invalid tag!";
        source.TagPrefix = "invalid prefix!";
        var failure = Assert.Single(validator.Validate(request).Errors);
        Assert.Equal(needsTagName ? "Router.RuleSetSources[0].TagName" : "Router.RuleSetSources[0].TagPrefix",
            failure.PropertyName);
    }

    [Fact]
    public void Invert_does_not_supply_a_condition_but_inverted_protocol_filter_is_valid() {
        var rule = new RouterRule { Name = "Protocol filter", Enabled = true, Invert = true, TargetsText = "# note" };
        var request = new RouterSettingsRequest { Router = new RouterSettingsDto { Rules = [rule] } };

        Assert.Contains(validator.Validate(request).Errors,
            error => error.PropertyName == "Router.Rules[0].TargetsText");
        rule.Protocols = [
            "http", "tls", "quic", "bittorrent", "dns", "stun", "dtls", "ssh", "rdp", "ntp",
            "wireguard", "openvpn", "ike", "tailscale", "sip"
        ];
        Assert.True(validator.Validate(request).IsValid);
        rule.Protocols = ["smtp"];
        Assert.Contains(validator.Validate(request).Errors, error => error.PropertyName == "Router.Rules[0].Protocols");
    }

    [Fact]
    public void Reports_syntax_errors_without_rejecting_unavailable_tags() {
        var source = MakeInlineSource();
        source.Enabled = false;
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Enabled = true,
                RuleSetSources = [source],
                Rules = [new RouterRule { Name = "Video", Enabled = true, TargetsText = "geo:video\nregexp:[" }]
            }
        };

        var failure = Assert.Single(validator.Validate(request).Errors);
        Assert.Equal("Router.Rules[0].TargetsText", failure.PropertyName);
        Assert.StartsWith("Line 2:", failure.ErrorMessage, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Active_rules_can_reference_tags_without_enabled_sources(bool includeDisabledSource) {
        var source = MakeInlineSource();
        source.Enabled = false;
        var rule = new RouterRule { Name = "Video", Enabled = true, TargetsText = "# note\ngeo:video" };
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Enabled = true, Rules = [rule], RuleSetSources = includeDisabledSource ? [source] : []
            }
        };
        Assert.Empty(validator.Validate(request).Errors);
    }

    [Fact]
    public void Inline_lists_accept_hosts_and_report_malformed_entries_on_original_lines() {
        var source = MakeInlineSource();
        source.InlineContent = "0.0.0.0 one.example two.example # local aliases\nregexp:[";
        var request = new RouterSettingsRequest { Router = new RouterSettingsDto { RuleSetSources = [source] } };

        Assert.Contains(validator.Validate(request).Errors, error =>
            error.PropertyName == "Router.RuleSetSources[0].InlineContent" &&
            error.ErrorMessage.StartsWith("Line 2:", StringComparison.Ordinal));
        source.InlineContent = "0.0.0.0 one.example two.example # local aliases";
        Assert.True(validator.Validate(request).IsValid);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Rejects_cycles_in_include_and_exclude(bool selfReference) {
        var first = new RouterPolicy { Name = "First", Tiers = [new RouterPolicyTier { Include = ["type:node"] }] };
        var second = new RouterPolicy { Name = "Second", Tiers = [new RouterPolicyTier { Include = ["#eu"] }] };
        first.Tiers[0].Include.Add($"type:node + @{(selfReference ? first.Id : second.Id):N}");
        second.Tiers[0].Exclude.Add($"@{first.Id:D}");
        var request = new RouterSettingsRequest { Router = new RouterSettingsDto { Policies = [first, second] } };
        Assert.Contains(validator.Validate(request).Errors, error => error.ErrorMessage.Contains("cycles"));
    }

    [Fact]
    public void Rejects_empty_tiers_bad_health_parameters_and_invalid_manual_tags() {
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Policies = [
                    new RouterPolicy {
                        Name = " ", FailThreshold = 0, RecoverThreshold = 0,
                        SwitchToleranceMs = -1, ProbeIntervalSeconds = 1, ProbeTimeoutMs = 1001
                    }
                ],
                Exits = [new RouterExit { Tags = ["##invalid"] }],
                NodeTags = [new RouterNodeTags { NodeId = Guid.NewGuid(), Tags = ["bad label"] }]
            }
        };
        var errors = validator.Validate(request).Errors.Select(error => error.PropertyName).ToHashSet();
        Assert.Subset(errors, new HashSet<string> {
            "Router.Policies[0].Tiers", "Router.Policies[0].Name",
            "Router.Policies[0].FailThreshold", "Router.Policies[0].RecoverThreshold",
            "Router.Policies[0].SwitchToleranceMs", "Router.Policies[0].ProbeTimeoutMs",
            "Router.Exits[0].Tags", "Router.NodeTags[0].Tags"
        });
    }

    [Theory]
    [InlineData("type:node +")]
    [InlineData("node:not-a-guid")]
    [InlineData("#eu || #ru")]
    [InlineData("@NoGuid")]
    public void Rejects_malformed_policy_expressions(string expression) {
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Policies = [
                    new RouterPolicy { Name = "Policy", Tiers = [new RouterPolicyTier { Include = [expression] }] }
                ]
            }
        };
        Assert.Contains(validator.Validate(request).Errors, error => error.ErrorMessage.Contains("expressions"));
    }

    private static RouterRuleSetSource MakeInlineSource() {
        return new RouterRuleSetSource {
            Name = "Video list", Kind = RouterRuleSetSourceKind.Inline, TagName = "geo:video",
            InlineContent = "video.example"
        };
    }
}