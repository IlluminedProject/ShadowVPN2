using System.Text.Json;
using System.Xml.Linq;
using ShadowVPN2.Contracts.Nodes;
using ShadowVPN2.Contracts.Routing;
using Xunit;

namespace ShadowVPN2.Frontend.Tests;

public sealed class RouterDrawerTests {
    [Fact]
    public async Task Replacement_shows_draft_outbound_instead_of_saved_secret() {
        var exit = new RouterExit {
            Name = "West", Target = new ExternalProxyExitTarget {
                Protocol = "socks", Endpoint = "proxy.example:1080", HasSecret = true
            }
        };
        await using var page = await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { Exits = [exit] },
            viewSecrets: true);
        await page.ClickAsync("Exits");
        await page.ClickAsync("Edit");
        await page.ClickAsync("Replace proxy");
        await page.InputAsync("external-proxy-input", "socks5://replacement.example:1080");
        await page.ClickAsync("Import");
        Assert.Contains("replacement.example:1080", (await page.ReadAsync()).Value);
        await page.ClickAsync("Show secret");
        Assert.Contains("draft-secret", (await page.ReadAsync()).Value);
        Assert.DoesNotContain("example-secret", (await page.ReadAsync()).Value);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Proxy_secret_is_loaded_only_when_authorized_and_requested(bool viewSecrets) {
        var exit = new RouterExit {
            Name = "West",
            Target = new ExternalProxyExitTarget
                { Protocol = "socks", Endpoint = "proxy.example:1080", HasSecret = true }
        };
        await using var page = await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { Exits = [exit] },
            viewSecrets: viewSecrets);
        await page.ClickAsync("Exits");
        await page.ClickAsync("Edit");
        var opened = await page.ReadAsync();
        Assert.Equal(viewSecrets, opened.Descendants("button").Any(button => button.Value == "Show secret"));
        Assert.DoesNotContain("example-secret", opened.Value);
        Assert.DoesNotContain(opened.Descendants("select"),
            select => select.Attribute("id")?.Value == "external-proxy-select");
        if (!viewSecrets) return;

        await page.ClickAsync("Show secret");
        Assert.Contains("example-secret", (await page.ReadAsync()).Value);
        await page.ClickAsync("Hide");
        Assert.DoesNotContain("example-secret", (await page.ReadAsync()).Value);
    }

    [Fact]
    public async Task Unnamed_proxy_exit_uses_a_consistent_name_in_the_exits_list() {
        var exit = new RouterExit {
            Name = " ",
            Target = new ExternalProxyExitTarget
                { Protocol = "socks", Endpoint = "proxy.example:1080", HasSecret = true }
        };
        await using var page = await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { Exits = [exit] });

        const string label = "proxy.example:1080 (socks)";
        await page.ClickAsync("Exits");
        Assert.Contains((await page.ReadAsync()).Descendants("th"), cell => cell.Value == label);
    }

    [Fact]
    public async Task Policy_tiers_reorder_through_callback_and_mark_editor_dirty() {
        var first = new RouterPolicyTier { Include = ["type:node"] };
        var second = new RouterPolicyTier { Include = ["type:proxy"] };
        var policy = new RouterPolicy { Name = "Order", Tiers = [first, second] };
        await using var page = await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { Policies = [policy] });
        await page.ClickAsync("Policies",
            tree => tree.Descendants("nav").Single(nav => nav.Attribute("aria-label")?.Value == "Router sections"));
        await page.ClickAsync("Edit",
            tree => tree.Descendants("tr").Single(row => row.Value.Contains("Order", StringComparison.Ordinal)));
        var view = await page.ReadAsync();
        Assert.DoesNotContain(view.Descendants("button"), button => button.Value.Trim() is "Up" or "Down");
        var tierIds = view.Descendants("fieldset").Where(field => field.Attribute("data-reorder-id") is not null)
            .Select(field => Guid.Parse(field.Attribute("data-reorder-id")!.Value)).ToArray();
        await page.ReorderPolicyTierAsync(tierIds[1], 0);
        Assert.Equal([second, first], policy.Tiers);
        Assert.Contains("Unsaved changes", (await page.ReadAsync()).Value);
    }

    [Fact]
    public async Task Policy_autocomplete_hides_canonical_duplicate_and_deduplicates_preview() {
        var nodeId = Guid.NewGuid();
        var exitId = Guid.NewGuid();
        var exit = new RouterExit {
            Id = exitId, Name = "Proxy East", Target = new ExternalProxyExitTarget {
                Protocol = "vless", OutboundJson = "{\"type\":\"socks\"}", NodeScope = RouterRuleNodeScope.Include,
                NodeIds = [nodeId]
            }
        };
        var policy = new RouterPolicy {
            Name = "Duplicates", Tiers = [new RouterPolicyTier { Include = [$"exit:{exitId:N}", $"EXIT:{exitId:D}"] }]
        };
        var node = new NodeResponse { Id = "node", NodeId = nodeId, Name = "primary-node", SiteOnly = false };
        await using var page =
            await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { Policies = [policy], Exits = [exit] },
                nodes: [node]);
        await page.ClickAsync("Policies",
            tree => tree.Descendants("nav").Single(nav => nav.Attribute("aria-label")?.Value == "Router sections"));
        await page.ClickAsync("Edit",
            tree => tree.Descendants("tr").Single(row => row.Value.Contains("Duplicates", StringComparison.Ordinal)));
        var view = await page.ReadAsync();
        Assert.Equal(1, view.Value.Split("Tier 1 (Local): Proxy East").Length - 1);
        var include = view.Descendants("input").Single(input =>
            input.Attribute("id")?.Value.EndsWith("-include", StringComparison.Ordinal) == true);
        await page.DispatchFocusAsync(include.Attribute("id")!.Value);
        view = await page.ReadAsync();
        var list = Assert.Single(view.Descendants("div"), item => item.Attribute("role")?.Value == "listbox");
        Assert.All(list.Descendants("button"), item => Assert.Equal("option", item.Attribute("role")?.Value));
        Assert.DoesNotContain(list.Descendants("button"),
            item => item.Value.Contains("Proxy East", StringComparison.Ordinal));
        Assert.DoesNotContain(list.Descendants("button"),
            item => item.Value.Contains("Exit ·", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Policy_drawer_adds_and_removes_stable_reference_chips_and_refreshes_preview() {
        var nodeId = Guid.NewGuid();
        var exit = new RouterExit {
            Id = Guid.NewGuid(), Name = "Proxy East", Tags = ["kz"], Target = new ExternalProxyExitTarget {
                Protocol = "vless", OutboundJson = "{\"type\":\"socks\"}", NodeScope = RouterRuleNodeScope.Include,
                NodeIds = [nodeId]
            }
        };
        var referenced = new RouterPolicy
            { Id = Guid.NewGuid(), Name = "East routes", Tiers = [new RouterPolicyTier { Include = ["#kz"] }] };
        var edited = new RouterPolicy
            { Id = Guid.NewGuid(), Name = "Preview", Tiers = [new RouterPolicyTier { Include = ["#kz"] }] };
        var node = new NodeResponse {
            Id = "node", NodeId = nodeId, Name = "Node East", SiteOnly = false
        };
        await using var page = await RouterPageRenderer.OpenAsync(new RouterSettingsResponse {
            Policies = [edited, referenced], Exits = [exit]
        }, nodes: [node]);

        await page.ClickAsync("Policies",
            tree => tree.Descendants("nav").Single(nav => nav.Attribute("aria-label")?.Value == "Router sections"));
        await page.ClickAsync("Edit",
            tree => tree.Descendants("tr").Single(row => row.Value.Contains("Preview", StringComparison.Ordinal)));
        var view = await page.ReadAsync();
        Assert.Contains("Node East", view.Value);
        Assert.Contains("#kz", view.Value);
        Assert.Contains("Live preview", view.Value);
        Assert.Contains("Tier 1 (Local): Proxy East", view.Value);
        var includeId = view.Descendants("input").Single(input =>
                ((string?)input.Attribute("id"))?.EndsWith("-include", StringComparison.Ordinal) == true)
            .Attribute("id")!
            .Value;
        Assert.DoesNotContain(view.Descendants("input"),
            input => ((string?)input.Attribute("id"))?.EndsWith("-exclude", StringComparison.Ordinal) == true);
        await page.InputAsync(includeId, $"@{referenced.Id:D}");
        await page.PressKeyAsync(includeId, "Enter");
        view = await page.ReadAsync();
        Assert.Contains("@East routes", view.Value);
        Assert.Contains("Tier 1 (Local)", view.Value);
        Assert.Contains("Fallback:", view.Value);
        await page.InputAsync(includeId, $"@{referenced.Id:D}");
        await page.PressKeyAsync(includeId, "Enter");
        Assert.Single((await page.ReadAsync()).Descendants("button"),
            button => (string?)button.Attribute("aria-label") == "Remove include @East routes");
        await page.InputAsync(includeId, $"exit:{exit.Id:D}");
        await page.PressKeyAsync(includeId, "Enter");
        await page.InputAsync(includeId, $"node:{nodeId:D}");
        await page.PressKeyAsync(includeId, "Enter");
        view = await page.ReadAsync();
        Assert.Contains("Node · Node East", view.Value);
        Assert.Contains("Local", view.Value);
        Assert.Contains("Exit · Proxy East", view.Value);
        await page.ClickAsync("Remove include @East routes");
        Assert.DoesNotContain((await page.ReadAsync()).Descendants("button"),
            button => (string?)button.Attribute("aria-label") == "Remove include @East routes");
        await page.ClickAsync("+ Add exclusion");
        view = await page.ReadAsync();
        var excludeId = view.Descendants("input").Single(input =>
                ((string?)input.Attribute("id"))?.EndsWith("-exclude", StringComparison.Ordinal) == true)
            .Attribute("id")!
            .Value;
        Assert.Contains(view.Descendants("label"), label => label.Value == "Exclude");
        Assert.Contains("Health & failover", view.Value);
        Assert.DoesNotContain(view.Descendants("label"), label => label.Value == "Selection" || label.Value == "Mesh");
        var probeInput = Assert.Single(view.Descendants("input"),
            input => input.Attribute("id")?.Value.EndsWith("probe-url", StringComparison.Ordinal) == true);
        Assert.NotNull(probeInput.Ancestors("details").FirstOrDefault());
        await page.ClickAsync("Remove include Exit · Proxy East");
        Assert.DoesNotContain((await page.ReadAsync()).Descendants("button"),
            button => (string?)button.Attribute("aria-label") == "Remove include Exit · Proxy East");
        await page.InputAsync(excludeId, $"node:{nodeId:D}");
        await page.PressKeyAsync(excludeId, "Enter");
        view = await page.ReadAsync();
        Assert.Contains("Node · Node East", view.Value);
        Assert.Contains("Excluded:", view.Value);
        await page.ClickAsync("Remove exclude Node · Node East");
        Assert.DoesNotContain((await page.ReadAsync()).Descendants("button"), button =>
            (string?)button.Attribute("aria-label") == "Remove exclude Node · Node East");
    }

    [Fact]
    public async Task Protocol_picker_searches_selects_removes_and_saves_multiple_protocols() {
        var rule = new RouterRule {
            Name = "Traffic", Enabled = true, TargetsText = "example.com", Protocols = ["tls"]
        };
        await using var page = await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { Rules = [rule] });
        await page.ClickAsync("Traffic");
        var id = $"rule-{rule.Id}-protocols";

        string[] Options(XElement tree) {
            return tree.Field($"{id}-options").Descendants("button")
                .Select(button => button.Value.Trim()).ToArray();
        }

        await page.InputAsync(id, "ipsec");
        Assert.Equal(["IKE (IPsec)"], Options(await page.ReadAsync()));
        await page.ProtocolKeyAsync("ArrowDown");
        await page.ProtocolKeyAsync("Enter");
        Assert.Equal(["tls", "ike"], rule.Protocols);
        Assert.DoesNotContain("IKE (IPsec)", Options(await page.ReadAsync()));

        await page.InputAsync(id, "WIRE");
        Assert.Equal(["WireGuard"], Options(await page.ReadAsync()));
        await page.ClickAsync("WireGuard");
        await page.ClickAsync("Remove TLS");
        await page.InputAsync(id, "not-a-protocol");
        Assert.Empty(Options(await page.ReadAsync()));
        Assert.Contains("No matching protocols", (await page.ReadAsync()).Value);
        await page.ProtocolKeyAsync("Escape");
        Assert.Equal("false", (string?)(await page.ReadAsync()).Field(id).Attribute("aria-expanded"));

        await page.ClickAsync("Done");
        Assert.Contains("Unsaved changes", (await page.ReadAsync()).Value);
        await page.SubmitAsync();
        Assert.Equal(["ike", "wireguard"], Assert.Single(Assert.Single(page.SavedSettings).Rules).Protocols);
    }

    [Fact]
    public async Task Invalid_ports_block_submission_and_closing_until_corrected() {
        const string error = "Enter ports or ascending ranges from 1 to 65535.";
        var rule = new RouterRule {
            Name = "Web rule", Enabled = true, TargetsText = "full:example.com",
            DestinationPorts = [new RouterDestinationPortRange { From = 443, To = 443 }]
        };
        await using var page = await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { Rules = [rule] });
        var portsId = $"rule-{rule.Id}-ports";
        await page.ClickAsync("Web rule");
        await page.InputAsync($"rule-{rule.Id}-targets", "full:example.net");
        await page.InputAsync(portsId, "8100-8000");

        var invalid = await page.ReadAsync();
        Assert.NotNull(invalid.Field(portsId).Attribute("data-dialog-prevent-enter-submit"));
        Assert.Equal("true", (string?)invalid.Field(portsId).Attribute("aria-invalid"));
        Assert.Contains(error, invalid.Value);
        Assert.Contains("Save settings", invalid.Value);

        await page.SubmitAsync();
        Assert.Empty(page.SavedSettings);
        await page.ClickAsync("Done");
        await page.ClickAsync("Close editor");
        await page.CancelDrawerAsync();
        var stillInvalid = await page.ReadAsync();
        Assert.Equal("8100-8000", (string?)stillInvalid.Field(portsId).Attribute("value"));
        Assert.Contains(error, stillInvalid.Value);
        Assert.NotNull(stillInvalid.DeleteRuleButton().Attribute("disabled"));
        await page.SubmitAsync();
        Assert.Empty(page.SavedSettings);

        await page.InputAsync(portsId, "8443, 9000-9010");
        var corrected = await page.ReadAsync();
        Assert.Equal("false", (string?)corrected.Field(portsId).Attribute("aria-invalid"));
        Assert.DoesNotContain(error, corrected.Value);
        Assert.Null(corrected.DeleteRuleButton().Attribute("disabled"));
        await page.ClickAsync("Done");
        Assert.Empty((await page.ReadAsync()).Descendants("dialog"));
        await page.SubmitAsync();

        var saved = Assert.Single(Assert.Single(page.SavedSettings).Rules);
        Assert.Equal("full:example.net", saved.TargetsText);
        Assert.Equal(new (ushort From, ushort To)[] { (8443, 8443), (9000, 9010) },
            saved.DestinationPorts.Select(range => (range.From, range.To)));
    }

    [Fact]
    public async Task Edited_source_marks_its_index_stale_and_hides_old_tags_from_inspection() {
        const string staleMessage = "Source changed. Save settings to update its tags.";
        var source = new RouterRuleSetSource {
            Name = "Catalog", Url = "https://github.com/example/catalog", TagPrefix = "geo"
        };
        var index = new RouterRuleSetIndexResponse {
            Sources = [
                new RouterRuleSetSourceStatus {
                    SourceId = source.Id, Fingerprint = RouterRuleSetSourceFingerprint.Compute(source),
                    Tags = [new RouterRuleSetTag { Tag = "geo:old" }]
                }
            ]
        };
        await using var page =
            await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { RuleSetSources = [source] }, index);
        await page.ClickAsync("Rule sets");
        Assert.DoesNotContain(staleMessage, (await page.ReadAsync()).Value);
        await page.ClickAsync("Tags");
        Assert.Equal("geo:old",
            Assert.Single((await page.ReadAsync()).Descendants("dialog").Single().Descendants("code")).Value);
        await page.ClickAsync("Done");

        await page.ClickAsync($"Edit {source.Name}");
        await page.ChangeAsync("router-source-url", "https://github.com/example/replacement");
        await page.ClickAsync("Done");
        var changed = await page.ReadAsync();
        Assert.Contains(staleMessage, changed.Value);
        Assert.Contains("0 tags", changed.Value);
        await page.ClickAsync("Tags");
        var inspection = Assert.Single((await page.ReadAsync()).Descendants("dialog"));
        Assert.Contains(staleMessage, inspection.Value);
        Assert.DoesNotContain("geo:old", inspection.Value);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Inline_tags_show_draft_names_and_resolution_even_without_an_index(bool failIndexLoad) {
        var first = new RouterRuleSetSource
            { Name = "First list", Kind = RouterRuleSetSourceKind.Inline, TagName = "local:Duplicate" };
        var draft = new RouterRuleSetSource
            { Name = "Draft list", Kind = RouterRuleSetSourceKind.Inline, TagName = "local:Current" };
        var rule = new RouterRule { Name = "Office rule", TargetsText = "LOCAL:current\nlocal:duplicate" };
        var index = new RouterRuleSetIndexResponse {
            Sources = [
                new RouterRuleSetSourceStatus {
                    SourceId = draft.Id,
                    Tags = [new RouterRuleSetTag { Tag = "local:old" }, new RouterRuleSetTag { Tag = "local:stale" }]
                }
            ]
        };
        await using var page =
            await RouterPageRenderer.OpenAsync(
                new RouterSettingsResponse { RuleSetSources = [first, draft], Rules = [rule] }, index,
                failIndexLoad);
        await page.ClickAsync("Rule sets");

        XElement DraftRow(XElement tree) {
            return tree.Field($"source-enabled-{draft.Id:N}").Ancestors("tr").First();
        }

        static string VisibleText(XElement element) {
            return string.Join(' ', element.Value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        }

        Assert.Contains("1 tags · 1 used · 0 shadowed", VisibleText(DraftRow(await page.ReadAsync())));
        await page.ClickAsync("Tags", DraftRow);
        var active = Assert.Single((await page.ReadAsync()).Descendants("dialog"));
        Assert.Equal("local:Current", Assert.Single(active.Descendants("code")).Value);
        var activeRow = Assert.Single(active.Descendants("li"));
        Assert.DoesNotContain("Active", activeRow.Value);
        Assert.Contains("Used", activeRow.Value);
        Assert.DoesNotContain("Disabled", activeRow.Value);
        await page.ClickAsync("Done");

        await page.ClickAsync($"Edit {draft.Name}", DraftRow);
        await page.ChangeAsync("router-source-tag", "local:duplicate");
        await page.ClickAsync("Done");
        Assert.Contains("1 tags · 0 used · 1 shadowed", VisibleText(DraftRow(await page.ReadAsync())));
        await page.ClickAsync("Tags", DraftRow);
        var shadowed = Assert.Single((await page.ReadAsync()).Descendants("dialog"));
        Assert.Equal("local:duplicate", Assert.Single(shadowed.Descendants("code")).Value);
        Assert.Contains("Shadowed by First list", Assert.Single(shadowed.Descendants("li")).Value);
        await page.ClickAsync("Done");

        await page.CheckAsync($"source-enabled-{draft.Id:N}", false);
        Assert.Contains("1 tags · 0 used · 0 shadowed", VisibleText(DraftRow(await page.ReadAsync())));
        await page.ClickAsync("Tags", DraftRow);
        var disabled = Assert.Single((await page.ReadAsync()).Descendants("dialog"));
        Assert.Equal("local:duplicate", Assert.Single(disabled.Descendants("code")).Value);
        Assert.Contains("This source is disabled.", disabled.Value);
        Assert.DoesNotContain("Disabled", Assert.Single(disabled.Descendants("li")).Value);
    }

    [Fact]
    public async Task Inline_source_drawer_renders_validation_beside_each_invalid_field() {
        var source = new RouterRuleSetSource {
            Name = "Local targets", Kind = RouterRuleSetSourceKind.Inline, TagName = "local:office",
            InlineContent = "example.net"
        };
        await using var page =
            await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { RuleSetSources = [source] });
        await page.ClickAsync("Rule sets");
        await page.ClickAsync($"Edit {source.Name}");
        await page.ChangeAsync("router-source-name", "");
        await page.ChangeAsync("router-source-tag", "invalid tag");
        await page.InputAsync("router-source-inline", "# comment only");
        await page.SubmitAsync();

        var drawer = Assert.Single((await page.ReadAsync()).Descendants("dialog"));
        Assert.Empty(drawer.ValidationMessagesFor("router-source-name"));
        Assert.Contains("Invalid rule-set tag name", drawer.ValidationMessagesFor("router-source-tag"));
        Assert.Contains("Inline rule-set sources must contain at least one target",
            drawer.ValidationMessagesFor("router-source-inline"));
        Assert.Empty(page.SavedSettings);
    }

    [Fact]
    public async Task Catalog_source_drawer_renders_url_and_prefix_validation_beside_the_fields() {
        var source = new RouterRuleSetSource {
            Name = "Office catalog", Format = RouterRuleSetSourceFormat.V2RayGeoSiteDat,
            Url = "https://example.net/geosite.dat", TagPrefix = "site"
        };
        await using var page =
            await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { RuleSetSources = [source] });
        await page.ClickAsync("Rule sets");
        await page.ClickAsync($"Edit {source.Name}");
        await page.ChangeAsync("router-source-url", "http://example.net/geosite.dat");
        await page.ChangeAsync("router-source-prefix", "invalid:prefix");
        await page.SubmitAsync();

        var drawer = Assert.Single((await page.ReadAsync()).Descendants("dialog"));
        Assert.Contains("Rule-set source URLs must be absolute HTTPS URLs without credentials",
            drawer.ValidationMessagesFor("router-source-url"));
        Assert.Contains("Invalid rule-set tag prefix", drawer.ValidationMessagesFor("router-source-prefix"));
        Assert.Empty(page.SavedSettings);
    }

    [Fact]
    public async Task Source_menu_creates_presets_and_custom_sources_in_the_editor() {
        var model = new RouterSettingsResponse();
        await using var page = await RouterPageRenderer.OpenAsync(model);
        await page.ClickAsync("Rule sets");

        XElement Menu(XElement tree) {
            return tree.Field("router-source-options");
        }

        await page.ClickAsync("Antifilter", Menu);
        var first = Assert.Single(model.RuleSetSources);
        var editor = Assert.Single((await page.ReadAsync()).Descendants("dialog"));
        Assert.Equal("https://antifilter.download/list/domains.lst",
            (string?)editor.Field("router-source-url").Attribute("value"));
        Assert.DoesNotContain("Antifilter", editor.Descendants("button").Select(button => button.Value.Trim()));
        await page.ClickAsync("Done");

        await page.ClickAsync("Antifilter", Menu);
        Assert.NotEqual(first.Id, model.RuleSetSources[1].Id);
        await page.ClickAsync("Done");
        await page.ClickAsync("Add URL source", Menu);
        Assert.NotNull(Assert.Single((await page.ReadAsync()).Descendants("dialog")).Field("router-source-url"));
        Assert.Null(model.RuleSetSources[2].Url);
        await page.ClickAsync("Done");
        await page.ClickAsync("New custom list", Menu);
        Assert.NotNull(Assert.Single((await page.ReadAsync()).Descendants("dialog")).Field("router-source-inline"));
        Assert.Equal(RouterRuleSetSourceKind.Inline, model.RuleSetSources[3].Kind);
    }

    [Fact]
    public async Task Per_source_refresh_becomes_available_after_save_without_waiting_for_index() {
        await using var page = await RouterPageRenderer.OpenAsync(new RouterSettingsResponse());
        await page.ClickAsync("Rule sets");
        await page.ClickAsync("Antifilter", tree => tree.Field("router-source-options"));
        await page.ClickAsync("Done");

        static bool IsRefreshButton(XElement button) {
            return (string?)button.Attribute("aria-label") == "Refresh antifilter-domains";
        }

        Assert.DoesNotContain((await page.ReadAsync()).Descendants("button"), IsRefreshButton);
        await page.SubmitAsync();
        Assert.Single(Assert.Single(page.SavedSettings).RuleSetSources);
        var refresh = Assert.Single((await page.ReadAsync()).Descendants("button"), IsRefreshButton);
        Assert.Null(refresh.Attribute("disabled"));
    }

    [Fact]
    public async Task Reordering_a_source_changes_priority_without_opening_the_editor() {
        var first = new RouterRuleSetSource
            { Name = "First", Kind = RouterRuleSetSourceKind.Inline, TagName = "office" };
        var second = new RouterRuleSetSource
            { Name = "Second", Kind = RouterRuleSetSourceKind.Inline, TagName = "office" };
        var model = new RouterSettingsResponse { RuleSetSources = [first, second] };
        await using var page = await RouterPageRenderer.OpenAsync(model);
        await page.ClickAsync("Rule sets");

        await page.ReorderSourceAsync(second.Id, 0);
        var tree = await page.ReadAsync();
        Assert.Equal([second, first], model.RuleSetSources);
        Assert.Empty(tree.Descendants("dialog"));
        Assert.Contains("Unsaved changes", tree.Value);

        await page.ClickAsync("Edit Second");
        var editor = Assert.Single((await page.ReadAsync()).Descendants("dialog"));
        Assert.Equal("Second", (string?)editor.Field("router-source-name").Attribute("value"));
    }

    [Fact]
    public async Task Source_format_binding_switches_fields_and_clears_the_hidden_value() {
        const string prefix = "router-source-prefix";
        const string name = "router-source-tag";
        const string format = "router-source-format";
        var source = new RouterRuleSetSource {
            Name = "Rules", Url = "https://example.com/office.json", TagName = "manual"
        };
        await using var page =
            await RouterPageRenderer.OpenAsync(new RouterSettingsResponse { RuleSetSources = [source] });
        await page.ClickAsync("Rule sets");
        await page.ClickAsync($"Edit {source.Name}");
        var singleFile = await page.ReadAsync();
        Assert.Null(singleFile.FindField(prefix));
        Assert.Equal("manual", (string?)singleFile.Field(name).Attribute("value"));

        await page.ChangeAsync(format, nameof(RouterRuleSetSourceFormat.V2RayGeoSiteDat));
        Assert.Equal(RouterRuleSetSourceFormat.V2RayGeoSiteDat, source.Format);
        Assert.Null(source.TagName);
        Assert.NotNull((await page.ReadAsync()).Field(prefix));
        Assert.Null((await page.ReadAsync()).FindField(name));
        await page.ChangeAsync(prefix, "site");
        Assert.Equal("site", source.TagPrefix);

        await page.ChangeAsync(format, nameof(RouterRuleSetSourceFormat.Auto));
        Assert.Equal(RouterRuleSetSourceFormat.Auto, source.Format);
        Assert.Null(source.TagPrefix);
        var automaticSingle = await page.ReadAsync();
        Assert.Null(automaticSingle.FindField(prefix));
        Assert.Equal("office", (string?)automaticSingle.Field(name).Attribute("value"));

        await page.ChangeAsync("router-source-url", "https://example.com/releases/geosite.dat");
        Assert.Null(source.TagName);
        var automaticCollection = await page.ReadAsync();
        Assert.NotNull(automaticCollection.Field(prefix));
        Assert.Null(automaticCollection.FindField(name));
        await page.ChangeAsync(prefix, "site-custom");
        await page.ClickAsync("Done");
        await page.SubmitAsync();

        var saved = Assert.Single(Assert.Single(page.SavedSettings).RuleSetSources);
        Assert.Equal(RouterRuleSetSourceFormat.Auto, saved.Format);
        Assert.Equal("site-custom", saved.TagPrefix);
        Assert.Null(saved.TagName);
    }

    [Fact]
    public async Task Rule_drawer_renders_formula_and_compiled_json_for_the_entire_inverted_match() {
        const string canonicalTag = "geo:Office";
        var source = new RouterRuleSetSource
            { Name = "Office", Kind = RouterRuleSetSourceKind.Inline, TagName = canonicalTag };
        var unavailable = new RouterRuleSetSource
            { Name = "Unavailable", Kind = RouterRuleSetSourceKind.Inline, TagName = "geo:unavailable" };
        var rule = new RouterRule {
            Name = "Block office rule", TargetsText = "full:example.com\ngeo:office\ngeo:unavailable",
            Networks = [RouterNetwork.Tcp],
            DestinationPorts = [new RouterDestinationPortRange { From = 8000, To = 8100 }], Protocols = ["tls"],
            Invert = true,
            Route = new RouterRoute { Kind = RouterRouteKind.Block }
        };
        var index = new RouterRuleSetIndexResponse {
            Sources = [
                new RouterRuleSetSourceStatus {
                    SourceId = source.Id, State = RouterRuleSetSourceSyncState.Synced,
                    Fingerprint = RouterRuleSetSourceFingerprint.Compute(source)
                },
                new RouterRuleSetSourceStatus {
                    SourceId = unavailable.Id, State = RouterRuleSetSourceSyncState.Synced,
                    Fingerprint = RouterRuleSetSourceFingerprint.Compute(unavailable)
                }
            ],
            Artifacts = [new RouterRuleSetArtifact { SourceId = source.Id, Tag = canonicalTag }]
        };
        await using var page = await RouterPageRenderer.OpenAsync(new RouterSettingsResponse
            { Rules = [rule], RuleSetSources = [source, unavailable] }, index);
        await page.ClickAsync("Block office rule");
        var drawer = Assert.Single((await page.ReadAsync()).Descendants("dialog"));
        const string formula = "NOT ((2 rule sets OR 1 targets) AND TCP AND ports 8000-8100 AND tls)";
        Assert.Contains(drawer.Descendants("p"), p => p.Value == $"{formula} → Block");
        var preview = Assert.Single(drawer.Descendants("details"),
            details => details.Value.Contains("Compiled sing-box JSON", StringComparison.Ordinal));
        var code = Assert.Single(Assert.Single(preview.Descendants("pre")).Elements("code"));

        using var json = JsonDocument.Parse(code.Value);
        var match = json.RootElement;
        Assert.Equal("logical", match.GetProperty("type").GetString());
        Assert.Equal("and", match.GetProperty("mode").GetString());
        Assert.True(match.GetProperty("invert").GetBoolean());
        Assert.Equal("route", match.GetProperty("action").GetString());
        Assert.Equal("router-block", match.GetProperty("outbound").GetString());
        var rules = match.GetProperty("rules");
        Assert.Equal(2, rules.GetArrayLength());
        Assert.Equal("or", rules[0].GetProperty("mode").GetString());
        Assert.Equal("example.com",
            Assert.Single(rules[0].GetProperty("rules")[0].GetProperty("domain").EnumerateArray()).GetString());
        Assert.Equal(RouterRuleSetRuntimeTag.FromCanonical(canonicalTag),
            Assert.Single(rules[0].GetProperty("rules")[1].GetProperty("rule_set").EnumerateArray()).GetString());
        Assert.Equal("tcp", Assert.Single(rules[1].GetProperty("network").EnumerateArray()).GetString());
        Assert.Equal("8000:8100", Assert.Single(rules[1].GetProperty("port_range").EnumerateArray()).GetString());
        Assert.Equal("tls", Assert.Single(rules[1].GetProperty("protocol").EnumerateArray()).GetString());

        var route = Assert.Single(drawer.Descendants("section"),
            section => (string?)section.Attribute("aria-label") == "Rule route");
        var kindId = Assert.Single(route.Descendants("label"), label => label.Value == "Target").Attribute("for")!
            .Value;
        await page.ChangeAsync(kindId, nameof(RouterRouteKind.Block));
        Assert.Contains((await page.ReadAsync()).Descendants("p"), p => p.Value == $"{formula} → Block");

        await page.InputAsync($"rule-{rule.Id}-targets", "full:example.com\ngeo:unavailable");
        var literalPreview = Assert.Single((await page.ReadAsync()).Descendants("pre"));
        using var literalJson = JsonDocument.Parse(literalPreview.Value);
        Assert.False(literalJson.RootElement.TryGetProperty("rule_set", out _));
        Assert.Equal("example.com",
            Assert.Single(literalJson.RootElement.GetProperty("domain").EnumerateArray()).GetString());
    }
}

file static class RouterDrawerElements {
    public static IEnumerable<string> ValidationMessagesFor(this XElement tree, string id) {
        return tree.Field(id).Parent!.Elements("div")
            .Where(element => (string?)element.Attribute("class") == "validation-message")
            .Select(element => element.Value);
    }

    public static XElement DeleteRuleButton(this XElement tree) {
        return Assert.Single(tree.Descendants("button"), button => button.Value == "Delete rule");
    }

    public static XElement? FindField(this XElement tree, string id) {
        return tree.Descendants().SingleOrDefault(element => (string?)element.Attribute("id") == id);
    }

    public static XElement Field(this XElement tree, string id) {
        return Assert.Single(tree.Descendants(), element => (string?)element.Attribute("id") == id);
    }
}