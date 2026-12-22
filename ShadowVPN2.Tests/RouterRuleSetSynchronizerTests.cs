using System.Net;
using System.Security.Cryptography;
using AwesomeAssertions;
using FluentValidation;
using Microsoft.Extensions.Logging.Abstractions;
using Raven.Client.Exceptions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Exceptions;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterRuleSetSynchronizerTests {
    [RavenServerFact]
    public async Task Artifacts_deduplicate_materialize_and_are_deleted_after_last_reference() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var store = new RouterRuleSetStore(documentStore);
        var root = Directory.CreateTempSubdirectory("router-rulesets-test-");
        try {
            var bytes = "SRS-test-body"u8.ToArray();
            var hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
            var compiledPath = Path.Combine(root.FullName, "compiled.srs");
            await File.WriteAllBytesAsync(compiledPath, bytes);
            var first = Artifact("geosite:one", Guid.NewGuid());
            var second = Artifact("geosite:two", Guid.NewGuid());
            var index = new EntityRouterRuleSetIndex { Artifacts = [first, second] };
            await store.SaveAsync(await store.LoadSnapshotAsync(default), index,
                new Dictionary<string, string> { [hash] = compiledPath }, default);
            File.Delete(compiledPath);

            var cache = Path.Combine(root.FullName, "other-node");
            var indexOnOtherNode = await store.LoadAsync(default);
            indexOnOtherNode.Artifacts.Select(artifact => artifact.Tag).Should().Equal(first.Tag, second.Tag);
            var materialized = await store.MaterializeAsync(indexOnOtherNode.Artifacts[0], cache, default);
            (await File.ReadAllBytesAsync(materialized)).Should().Equal(bytes);
            materialized.Should().Be(Path.Combine(cache, hash + ".srs"));
            await File.WriteAllBytesAsync(materialized, new byte[bytes.Length]);
            (await store.MaterializeAsync(indexOnOtherNode.Artifacts[1], cache, default)).Should().Be(materialized);
            (await File.ReadAllBytesAsync(materialized)).Should().Equal(bytes);

            index.Artifacts = [second];
            await store.SaveAsync(await store.LoadSnapshotAsync(default), index, new Dictionary<string, string>(),
                default);
            File.Delete(materialized);
            (await File.ReadAllBytesAsync(await store.MaterializeAsync(second, cache, default))).Should().Equal(bytes);

            index.Artifacts = [];
            await store.SaveAsync(await store.LoadSnapshotAsync(default), index, new Dictionary<string, string>(),
                default);
            using var session = documentStore.OpenAsyncSession();
            var blobs = await session.Advanced.LoadStartingWithAsync<EntityRouterRuleSetBlob>(
                EntityRouterRuleSetBlob.DocumentPrefix);
            blobs.Should().BeEmpty();

            RouterRuleSetArtifact Artifact(string tag, Guid sourceId) {
                return new RouterRuleSetArtifact {
                    Tag = tag,
                    SourceId = sourceId,
                    Sha256 = hash,
                    Format = RouterRuleSetFormat.Binary,
                    SizeBytes = bytes.Length,
                    UpdatedAt = DateTimeOffset.UtcNow
                };
            }
        }
        finally {
            root.Delete(true);
        }
    }

    [RavenServerFact]
    public async Task Refresh_indexes_unused_inline_sources_and_compiles_only_referenced_tags() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var store = new RouterRuleSetStore(documentStore);
        var cli = new RecordingRuleSetCli();
        var synchronizer = new RouterRuleSetSynchronizer(store, new RouterRuleSetSourcePreparer(null!, cli),
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        var root = Directory.CreateTempSubdirectory("router-rulesets-test-");
        try {
            var used = new RouterRuleSetSource {
                Name = "Used", Kind = RouterRuleSetSourceKind.Inline, TagName = "used", InlineContent = "good.example"
            };
            var unused = new RouterRuleSetSource {
                Name = "Unused", Kind = RouterRuleSetSourceKind.Inline, TagName = "unused",
                InlineContent = "other.example"
            };
            RouterRuleSetSource[] sources = [used, unused];
            var references = RouterRuleTargetParser.Parse("ruleset:used").RuleSetReferences;
            await synchronizer.SynchronizeAsync(sources, root.FullName, references, true);

            var index = await synchronizer.GetRuleSetIndexAsync();
            index.Sources.SelectMany(source => source.Tags).Select(tag => tag.Tag).Should().Equal("used", "unused");
            index.Artifacts.Select(artifact => artifact.Tag).Should().Equal("used");
            cli.CompiledSources.Should().ContainSingle().Which.Should().Contain("good.example");
            await synchronizer.SynchronizeAsync(sources, root.FullName, references);
            cli.CompiledSources.Should().ContainSingle();

            var materialized = await synchronizer.MaterializeAsync(sources, root.FullName, references, default);
            materialized.Select(ruleSet => ruleSet.Tag).Should().Equal("used");
        }
        finally {
            root.Delete(true);
        }
    }

    [RavenServerFact]
    public async Task Publish_rejects_stale_configuration_and_index_snapshots() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var store = new RouterRuleSetStore(documentStore);
        var paths = new Dictionary<string, string>();
        var staleConfiguration = await store.LoadSnapshotAsync(default);
        using (var session = documentStore.OpenAsyncSession()) {
            var configuration = new EntityGlobalConfiguration();
            await session.StoreAsync(configuration, configuration.Id);
            await session.SaveChangesAsync();
        }

        await Assert.ThrowsAsync<ConcurrencyException>(() =>
            store.SaveAsync(staleConfiguration, new EntityRouterRuleSetIndex(), paths, default));
        var staleIndex = await store.LoadSnapshotAsync(default);
        await store.SaveAsync(staleIndex, new EntityRouterRuleSetIndex {
            Sources = [new RouterRuleSetSourceStatus { SourceName = "winner" }]
        }, paths, default);
        await Assert.ThrowsAsync<ConcurrencyException>(() =>
            store.SaveAsync(staleIndex, new EntityRouterRuleSetIndex(), paths, default));
        (await store.LoadAsync(default)).Sources.Should().ContainSingle().Which.SourceName.Should().Be("winner");
    }

    [RavenServerFact]
    public async Task Refresh_retries_with_the_configuration_committed_during_compilation() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var store = new RouterRuleSetStore(documentStore);
        var cli = new RecordingRuleSetCli();
        var synchronizer = new RouterRuleSetSynchronizer(store, new RouterRuleSetSourcePreparer(null!, cli),
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        using var directory = new TemporaryRuleSetDirectory();
        var source = new RouterRuleSetSource {
            Name = "Old", Kind = RouterRuleSetSourceKind.Inline, TagName = "old", InlineContent = "old.example"
        };
        var snapshot = await store.LoadSnapshotAsync(default);
        snapshot.Configuration.Router.Enabled = true;
        snapshot.Configuration.Router.RuleSetSources = [source];
        snapshot.Configuration.Router.Rules = [new RouterRule { Enabled = true, TargetsText = "ruleset:old" }];
        await store.SaveAsync(snapshot, snapshot.Index, new Dictionary<string, string>(), default);
        cli.BeforeCompile = async () => {
            cli.BeforeCompile = null;
            using var session = documentStore.OpenAsyncSession();
            var configuration = await session.LoadAsync<EntityGlobalConfiguration>(snapshot.Configuration.Id);
            configuration.Router.RuleSetSources = [
                new RouterRuleSetSource {
                    Name = "New", Kind = RouterRuleSetSourceKind.Inline, TagName = "new", InlineContent = "new.example"
                }
            ];
            configuration.Router.Rules[0].TargetsText = "ruleset:new";
            await session.SaveChangesAsync();
        };

        await synchronizer.SynchronizeConfigurationAsync(directory.Path, true, false, default);
        var published = await store.LoadAsync(default);
        published.Artifacts.Should().ContainSingle().Which.Tag.Should().Be("new");
        cli.CompiledSources.Should().HaveCount(2);
        using var read = documentStore.OpenAsyncSession();
        (await read.Advanced.LoadStartingWithAsync<EntityRouterRuleSetBlob>(EntityRouterRuleSetBlob.DocumentPrefix))
            .Should().ContainSingle().Which.Id.Should().EndWith(published.Artifacts[0].Sha256);
    }

    [RavenServerFact]
    public async Task Age_refresh_rebuilds_required_payload_and_leaves_a_fresh_index_unchanged() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var store = new RouterRuleSetStore(documentStore);
        var cli = new RecordingRuleSetCli();
        var synchronizer = new RouterRuleSetSynchronizer(store, new RouterRuleSetSourcePreparer(null!, cli),
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        var source = new RouterRuleSetSource {
            Name = "Inline", Kind = RouterRuleSetSourceKind.Inline, TagName = "used", InlineContent = "test.example"
        };
        using var directory = new TemporaryRuleSetDirectory();
        const string targets = "ruleset:used";
        await synchronizer.SynchronizeAsync([source], directory.Path,
            RouterRuleTargetParser.Parse(targets).RuleSetReferences, true);
        var snapshot = await store.LoadSnapshotAsync(default);
        var first = snapshot.Index.Artifacts.Single();
        var previous = snapshot.Index.Sources.Single();
        snapshot.Index.Sources = [
            new RouterRuleSetSourceStatus {
                SourceId = previous.SourceId, SourceName = previous.SourceName, Tags = previous.Tags,
                Fingerprint = previous.Fingerprint, LastSyncedAt = DateTimeOffset.UtcNow.AddHours(-25)
            }
        ];
        snapshot.Configuration.Router.Enabled = true;
        snapshot.Configuration.Router.RuleSetSources = [source];
        snapshot.Configuration.Router.Rules = [new RouterRule { TargetsText = targets, Enabled = true }];
        await store.SaveAsync(snapshot, snapshot.Index, new Dictionary<string, string>(), default);
        cli.OutputSuffix = "changed";

        (await synchronizer.SynchronizeConfigurationAsync(directory.Path, false, true, default)).Refreshed.Should()
            .Be(1);
        var refreshed = await store.LoadSnapshotAsync(default);
        refreshed.Index.Artifacts.Should().ContainSingle().Which.Sha256.Should().NotBe(first.Sha256);
        (await synchronizer.SynchronizeConfigurationAsync(directory.Path, false, true, default)).Refreshed.Should()
            .Be(0);
        (await store.LoadSnapshotAsync(default)).IndexChangeVector.Should().Be(refreshed.IndexChangeVector);
        cli.CompiledSources.Should().HaveCount(2);
    }

    [RavenServerFact]
    public async Task Saving_a_new_reference_to_a_removed_catalog_tag_returns_a_bad_request() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var store = new RouterRuleSetStore(documentStore);
        using var handler = new RedirectMessageHandler(new HttpResponseMessage(HttpStatusCode.OK) {
            Content = new StringContent("""{"tree":[{"path":"present.srs","type":"blob"}]}""")
        });
        var synchronizer = new RouterRuleSetSynchronizer(store,
            new RouterRuleSetSourcePreparer(new TestHttpClientFactory(handler), new RecordingRuleSetCli()),
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        var settings = new RouterSettingsService(null!, new RouterSettingsValidator(), synchronizer);
        var source = new RouterRuleSetSource {
            Name = "Catalog", Kind = RouterRuleSetSourceKind.Url, Format = RouterRuleSetSourceFormat.GitHubSrsCatalog,
            Url = "https://github.com/example/catalog", TagPrefix = "catalog"
        };
        var snapshot = await store.LoadSnapshotAsync(default);
        await store.SaveAsync(snapshot, new EntityRouterRuleSetIndex {
            Sources = [
                new RouterRuleSetSourceStatus {
                    SourceId = source.Id, SourceName = source.GetDisplayName(), LastSyncedAt = DateTimeOffset.UtcNow,
                    Fingerprint = RouterRuleSetSourceFingerprint.Compute(source),
                    Tags = [new RouterRuleSetTag { Tag = "catalog:removed" }]
                }
            ]
        }, new Dictionary<string, string>(), default);

        var error = await Assert.ThrowsAsync<AppException>(() => settings.UpdateAsync(new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Enabled = true, RuleSetSources = [source], Rules = [
                    new RouterRule {
                        Enabled = true, Name = "New reference", TargetsText = "ruleset:catalog:removed"
                    }
                ]
            }
        }));
        error.StatusCode.Should().Be(400);
        error.Message.Should().Contain("catalog:removed");
        handler.Requests.Should().ContainSingle();
    }

    [RavenServerFact]
    public async Task Saving_sources_without_rules_indexes_new_and_edited_urls_only_when_enabled() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var store = new RouterRuleSetStore(documentStore);
        using var handler = new RedirectMessageHandler(
            new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new StringContent("""{"tree":[{"path":"first.srs","type":"blob"}]}""") },
            new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new StringContent("""{"tree":[{"path":"second.srs","type":"blob"}]}""") },
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var synchronizer = new RouterRuleSetSynchronizer(store,
            new RouterRuleSetSourcePreparer(new TestHttpClientFactory(handler), new RecordingRuleSetCli()),
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        var settings = new RouterSettingsService(null!, new RouterSettingsValidator(), synchronizer);
        var source = new RouterRuleSetSource {
            Name = "Catalog", Format = RouterRuleSetSourceFormat.GitHubSrsCatalog,
            Url = "https://github.com/example/first", TagPrefix = "catalog"
        };
        var request = new RouterSettingsRequest { Router = new RouterSettingsDto { RuleSetSources = [source] } };

        await settings.UpdateAsync(request);
        Assert.Empty(handler.Requests);

        request.Router.Enabled = true;
        await settings.UpdateAsync(request);
        var first = Assert.Single((await settings.GetRuleSetIndexAsync()).Sources);
        Assert.Equal("catalog:first", Assert.Single(first.Tags).Tag);
        Assert.NotNull(first.LastSyncedAt);

        source.Url = "https://github.com/example/second";
        await settings.UpdateAsync(request);
        var second = Assert.Single((await settings.GetRuleSetIndexAsync()).Sources);
        Assert.Equal("catalog:second", Assert.Single(second.Tags).Tag);
        Assert.NotEqual(first.Fingerprint, second.Fingerprint);

        source.Url = "https://github.com/example/unavailable";
        await settings.UpdateAsync(request);
        var saved = await store.LoadSnapshotAsync(default);
        Assert.Empty(saved.Index.Artifacts);
        Assert.Equal(source.Url, Assert.Single(saved.Configuration.Router.RuleSetSources).Url);
        Assert.NotNull(Assert.Single(saved.Index.Sources).Error);
        Assert.Equal(
            [
                "/repos/example/first/git/trees/HEAD", "/repos/example/second/git/trees/HEAD",
                "/repos/example/unavailable/git/trees/HEAD"
            ],
            handler.Requests.Select(uri => uri.AbsolutePath));
    }

    [RavenServerFact]
    public async Task Lazily_loading_a_catalog_publishes_new_tags_and_updates_the_index_age() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var store = new RouterRuleSetStore(documentStore);
        using var handler = new RedirectMessageHandler(
            new HttpResponseMessage(HttpStatusCode.OK) {
                Content = new StringContent(
                    """{"tree":[{"path":"used.srs","type":"blob"},{"path":"new.srs","type":"blob"}]}""")
            },
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent("SRSx"u8.ToArray()) });
        var synchronizer = new RouterRuleSetSynchronizer(store,
            new RouterRuleSetSourcePreparer(new TestHttpClientFactory(handler), new RecordingRuleSetCli()),
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        using var directory = new TemporaryRuleSetDirectory();
        var source = new RouterRuleSetSource {
            Name = "Catalog", Format = RouterRuleSetSourceFormat.GitHubSrsCatalog,
            Url = "https://github.com/example/catalog", TagPrefix = "catalog"
        };
        var indexedAt = DateTimeOffset.UtcNow.AddHours(-1);
        await store.SaveAsync(await store.LoadSnapshotAsync(default), new EntityRouterRuleSetIndex {
            Sources = [
                new RouterRuleSetSourceStatus {
                    SourceId = source.Id, SourceName = source.GetDisplayName(), LastSyncedAt = indexedAt,
                    Fingerprint = RouterRuleSetSourceFingerprint.Compute(source),
                    Tags = [new RouterRuleSetTag { Tag = "catalog:used" }]
                }
            ]
        }, new Dictionary<string, string>(), default);

        var references = RouterRuleTargetParser.Parse("catalog:used").RuleSetReferences;
        await synchronizer.SynchronizeAsync([source], directory.Path, references);

        var index = await store.LoadAsync(default);
        var status = Assert.Single(index.Sources);
        Assert.Equal(["catalog:new", "catalog:used"], status.Tags.Select(tag => tag.Tag));
        Assert.True(status.LastSyncedAt > indexedAt);
        Assert.Equal("catalog:used", Assert.Single(index.Artifacts).Tag);
        Assert.Equal(2, handler.Requests.Count);
    }

    [RavenServerFact]
    public async Task Disabling_router_saves_even_when_an_enabled_rule_has_a_missing_tag() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var store = new RouterRuleSetStore(documentStore);
        var synchronizer = new RouterRuleSetSynchronizer(store,
            new RouterRuleSetSourcePreparer(null!, new RecordingRuleSetCli()),
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        var settings = new RouterSettingsService(null!, new RouterSettingsValidator(), synchronizer);
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Enabled = true, RuleSetSources = [], Rules = [
                    new RouterRule {
                        Name = "Broken rule", Enabled = true, TargetsText = "ruleset:missing"
                    }
                ]
            }
        };
        await Assert.ThrowsAsync<ValidationException>(() => settings.UpdateAsync(request));
        request.Router.Enabled = false;
        await settings.UpdateAsync(request);
        var configuration = (await store.LoadSnapshotAsync(default)).Configuration.Router;
        configuration.Enabled.Should().BeFalse();
        configuration.Rules.Should().ContainSingle().Which.TargetsText.Should().Be("ruleset:missing");
    }

    [RavenServerFact]
    public async Task Rule_set_defaults_can_be_reordered_and_all_removed_in_raven() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        using (var session = store.OpenAsyncSession()) {
            var config = new EntityGlobalConfiguration();
            config.Router.RuleSetSources.Select(source => source.TagPrefix).Should().Equal("geosite", "geoip");
            config.Router.RuleSetSources.Reverse();
            await session.StoreAsync(config, config.Id);
            await session.SaveChangesAsync();
        }

        using (var session = store.OpenAsyncSession()) {
            var config =
                await session.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId);
            config.Router.RuleSetSources.Select(source => source.TagPrefix).Should().Equal("geoip", "geosite");
            config.Router.RuleSetSources.Clear();
            await session.SaveChangesAsync();
        }

        using var readSession = store.OpenAsyncSession();
        var reloaded = await readSession.LoadAsync<EntityGlobalConfiguration>(
            EntityGlobalConfiguration.ConfigurationDocumentId);
        reloaded.Router.RuleSetSources.Should().BeEmpty();
    }

    [Fact]
    public async Task Redirect_to_http_is_rejected() {
        using var client = new HttpClient(new RedirectMessageHandler(Redirect("http://internal.example/rules.srs")));

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() =>
            RouterRuleSetSynchronizer.SendWithRedirectsAsync(client,
                new Uri("https://rules.example/start.srs"), CancellationToken.None));

        exception.Message.Should().Contain("HTTPS");
    }

    [Fact]
    public async Task Fourth_https_redirect_is_rejected_before_the_next_request() {
        using var handler = new RedirectMessageHandler(Redirect("/one"), Redirect("/two"), Redirect("/three"),
            Redirect("/four"));
        using var client = new HttpClient(handler);

        await Assert.ThrowsAsync<HttpRequestException>(() => RouterRuleSetSynchronizer.SendWithRedirectsAsync(client,
            new Uri("https://rules.example/start"), CancellationToken.None));
        handler.Requests.Select(request => request.AbsolutePath).Should().Equal("/start", "/one", "/two", "/three");
    }

    [Fact]
    public async Task Valid_https_redirect_is_followed() {
        using var handler = new RedirectMessageHandler(Redirect("https://cdn.example/final.srs"),
            new HttpResponseMessage(HttpStatusCode.OK));
        using var client = new HttpClient(handler);

        using var response = await RouterRuleSetSynchronizer.SendWithRedirectsAsync(client,
            new Uri("https://rules.example/start.srs"), CancellationToken.None);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        handler.Requests.Select(request => request.AbsoluteUri).Should()
            .Equal("https://rules.example/start.srs", "https://cdn.example/final.srs");
    }

    private static HttpResponseMessage Redirect(string location) {
        return new HttpResponseMessage(HttpStatusCode.TemporaryRedirect) {
            Headers = { Location = new Uri(location, UriKind.RelativeOrAbsolute) }
        };
    }

    private sealed class TemporaryRuleSetDirectory : IDisposable {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("router-rulesets-test-");

        public string Path {
            get => directory.FullName;
        }

        public void Dispose() {
            directory.Delete(true);
        }
    }

    private sealed class RecordingRuleSetCli : IRouterRuleSetCli {
        public string OutputSuffix { get; set; } = string.Empty;
        public Func<Task>? BeforeCompile { get; set; }
        public List<string> CompiledSources { get; } = [];

        public Task DecompileAsync(string input, string output, CancellationToken token) {
            return File.WriteAllTextAsync(output, File.ReadAllText(input)[3..], token);
        }

        public async Task CompileAsync(string input, string output, CancellationToken cancellationToken) {
            var source = await File.ReadAllTextAsync(input, cancellationToken);
            CompiledSources.Add(source);
            if (BeforeCompile is { } beforeCompile) await beforeCompile();
            await File.WriteAllTextAsync(output, "SRS" + source + OutputSuffix, cancellationToken);
        }

        public Task ConvertAdGuardAsync(string input, string output, CancellationToken cancellationToken) {
            throw new NotSupportedException();
        }
    }

    private sealed class TestHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory {
        public HttpClient CreateClient(string name) {
            return new HttpClient(handler, false);
        }
    }

    private sealed class RedirectMessageHandler(params HttpResponseMessage[] responses) : HttpMessageHandler {
        private readonly Queue<HttpResponseMessage> responses = new(responses);
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) {
            Requests.Add(request.RequestUri!);
            return Task.FromResult(responses.Dequeue());
        }
    }
}