using System.Reflection;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.AspNetCore.Components.Rendering;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Frontend.Components.Router;
using Xunit;

namespace ShadowVPN2.Frontend.Tests;

public sealed class RouterSyncComponentTests : BunitContext {
    public RouterSyncComponentTests() {
        var authorization = AddAuthorization();
        authorization.SetPolicies("Settings.Manage");
    }

    [Fact]
    public void Rule_lists_line_errors_and_pending_references_then_reclassifies_on_index_update() {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var source = CreateSource();
        var model = new RouterSettingsDto {
            Rules = [
                new RouterRule {
                    Name = "Example", TargetsText = "# comment\nruleset:missing\nruleset:geo:unknown",
                    Networks = [RouterNetwork.Tcp], Invert = true
                }
            ],
            RuleSetSources = [source]
        };
        var status = new RouterRuleSetSourceStatus {
            SourceId = source.Id,
            Fingerprint = RouterRuleSetSourceFingerprint.Compute(source),
            State = RouterRuleSetSourceSyncState.Syncing
        };
        var cut = RenderInForm<RouterRulesTab>(model, builder => builder.AddAttribute(2, nameof(RouterRulesTab.Index),
            new RouterRuleSetIndexResponse { Sources = [status] }));

        var title = cut.Find(".badge.text-bg-danger").GetAttribute("title");
        Assert.Contains("Line 2: Rule set 'missing' not found in enabled sources", title);
        Assert.Contains("Line 3: Rule set 'geo:unknown' is awaiting source synchronization", title);
        cut.Find("button.router-rule-row__content").Click();
        Assert.Contains("awaiting source synchronization", cut.Find(".target-diagnostics").TextContent);
        Assert.Contains("sing-box skips this rule", cut.Find(".target-diagnostics").TextContent);
        var preview = Assert.Single(cut.FindAll("dialog details"),
            details => details.QuerySelector("summary")?.TextContent == "Compiled sing-box JSON");
        Assert.Contains("Rule skipped: no available targets.", preview.TextContent);
        Assert.Null(preview.QuerySelector("pre"));

        cut.Render(parameters => parameters
            .Add(cascade => cascade.Value, cut.Instance.Value)
            .AddChildContent<RouterRulesTab>(child => child
                .Add(tab => tab.Model, model)
                .Add(tab => tab.Index,
                    new RouterRuleSetIndexResponse
                        { Sources = [status with { State = RouterRuleSetSourceSyncState.Synced }] })));
        Assert.Contains("Line 3: Rule set 'geo:unknown' not found in enabled sources",
            cut.Find(".badge.text-bg-danger").GetAttribute("title"));
    }

    [Fact]
    public void Syncing_source_shows_node_cache_and_full_tooltip() {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var auth = AddAuthorization();
        auth.SetAuthorized("operator");
        auth.SetPolicies("Settings.Manage");
        var api = DispatchProxy.Create<IRouterApplicationService, RouterPageRenderer.RouterApi>();
        var source = CreateSource();
        var model = new RouterSettingsDto { RuleSetSources = [source] };
        var attempted = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var status = new RouterRuleSetSourceStatus {
            SourceId = source.Id,
            Fingerprint = RouterRuleSetSourceFingerprint.Compute(source),
            State = RouterRuleSetSourceSyncState.Syncing,
            SyncingNodeName = "Worker A",
            LastAttemptAt = attempted,
            LastSyncedAt = attempted.AddHours(-1),
            LastSucceededNodeName = "Worker B",
            Error = "Download failed\r\nAdditional diagnostic",
            ErrorDetails = "Remote returned an unexpected status code",
            NodeErrors = [
                new RouterRuleSetNodeError(Guid.NewGuid(), "Worker C", "Timed out", "Request deadline exceeded",
                    attempted)
            ],
            NextRetryAt = attempted.AddHours(1)
        };
        var savedIds = new HashSet<Guid> { source.Id };
        var cut = RenderInForm<RouterRuleSetsTab>(model, builder => {
            builder.AddAttribute(2, nameof(RouterRuleSetsTab.Index),
                new RouterRuleSetIndexResponse { Sources = [status] });
            builder.AddAttribute(3, nameof(RouterRuleSetsTab.RouterApi), api);
            builder.AddAttribute(4, nameof(RouterRuleSetsTab.SavedSourceIds), savedIds);
        });

        var badge = cut.Find(".badge.bg-info-subtle");
        Assert.Equal("Syncing", badge.TextContent.Trim());
        var title = badge.GetAttribute("title");
        Assert.Contains("Syncing on Worker A", title);
        Assert.Contains($"Last attempt: {attempted.ToLocalTime():g}", title);
        Assert.Contains($"Last successful sync: {attempted.AddHours(-1).ToLocalTime():g} on Worker B", title);
        Assert.Contains($"Next retry: {attempted.AddHours(1).ToLocalTime():g}", title);
        Assert.Equal("Download failed", cut.Find("tbody div.text-danger").TextContent.Trim());
        Assert.Contains($"Worker C · {attempted.ToLocalTime():g}\nRequest deadline exceeded", title);
        Assert.DoesNotContain("Remote returned an unexpected status code", title);
        Assert.Contains("Last successful index available.", title);
        Assert.Contains("Syncing on Worker A", cut.Find("tbody").TextContent);
        Assert.False(cut.Find("button[aria-label='Refresh Catalog']").HasAttribute("disabled"));

        cut.Render(parameters => parameters
            .Add(cascade => cascade.Value, cut.Instance.Value)
            .AddChildContent<RouterRuleSetsTab>(child => child
                .Add(tab => tab.Model, model)
                .Add(tab => tab.RouterApi, api)
                .Add(tab => tab.SavedSourceIds, savedIds)
                .Add(tab => tab.Index,
                    new RouterRuleSetIndexResponse
                        { Sources = [status with { State = RouterRuleSetSourceSyncState.Failed }] })));
        Assert.Contains("Request deadline exceeded", cut.Find(".badge.bg-danger-subtle").GetAttribute("title"));
        Assert.Single(cut.FindAll("details .rule-set-error-details"));
        Assert.Contains("Using cached tags from", cut.Find("tbody").TextContent);
        cut.Find("button[aria-label='Refresh Catalog']").Click();
        var request = Assert.Single(((RouterPageRenderer.RouterApi)api).Refreshes);
        Assert.Equal(source.Id, request.SourceId);
        Assert.DoesNotContain("Queued synchronization", cut.Markup);
    }

    [Fact]
    public void Failed_sync_for_changed_settings_preserves_error_but_hides_previous_tags() {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var auth = AddAuthorization();
        auth.SetAuthorized("operator");
        auth.SetPolicies("Settings.Manage");
        var api = DispatchProxy.Create<IRouterApplicationService, RouterPageRenderer.RouterApi>();
        var source = CreateSource();
        var previousFingerprint = RouterRuleSetSourceFingerprint.Compute(source);
        source.Url = "https://github.com/example/replacement";
        var model = new RouterSettingsDto { RuleSetSources = [source] };
        var status = new RouterRuleSetSourceStatus {
            SourceId = source.Id,
            Fingerprint = previousFingerprint,
            SyncFingerprint = RouterRuleSetSourceFingerprint.Compute(source),
            Tags = [new RouterRuleSetTag { Tag = "geo:previous" }],
            State = RouterRuleSetSourceSyncState.Failed,
            Error = "Replacement download failed"
        };
        var cut = RenderInForm<RouterRuleSetsTab>(model, builder => {
            builder.AddAttribute(2, nameof(RouterRuleSetsTab.Index),
                new RouterRuleSetIndexResponse { Sources = [status] });
            builder.AddAttribute(3, nameof(RouterRuleSetsTab.RouterApi), api);
            builder.AddAttribute(4, nameof(RouterRuleSetsTab.SavedSourceIds), new HashSet<Guid> { source.Id });
        });

        Assert.Equal("Failed", cut.Find(".badge.bg-danger-subtle").TextContent.Trim());
        Assert.Contains("Replacement download failed", cut.Find("tbody").TextContent);
        Assert.Contains("0 tags", cut.Find("tbody").TextContent);
        Assert.False(cut.Find("button[aria-label='Refresh Catalog']").HasAttribute("disabled"));
        cut.FindAll("button").Single(button => button.TextContent.Trim() == "Tags").Click();
        var inspector = cut.Find("dialog");
        Assert.Contains("Cached tags belong to previous settings", inspector.TextContent);
        Assert.Null(inspector.QuerySelector("button[aria-label='View contents of geo:previous']"));
    }

    private IRenderedComponent<CascadingValue<EditContext>> RenderInForm<T>(RouterSettingsDto model,
        Action<RenderTreeBuilder> addAttributes) where T : IComponent {
        return Render<CascadingValue<EditContext>>(parameters => parameters
            .Add(cascade => cascade.Value, new EditContext(model))
            .Add(cascade => cascade.ChildContent, (RenderFragment)(builder => {
                builder.OpenComponent<T>(0);
                builder.AddAttribute(1, "Model", model);
                addAttributes(builder);
                builder.CloseComponent();
            })));
    }

    private static RouterRuleSetSource CreateSource() {
        return new RouterRuleSetSource {
            Name = "Catalog",
            Url = "https://github.com/example/catalog",
            TagPrefix = "geo"
        };
    }
}