using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using AwesomeAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Raven.Client.Documents;
using Raven.Client.Documents.Session;
using Raven.Client.Exceptions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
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
            var snapshot = await RouterRuleSetStore.LoadSnapshotAsync(documentStore, default);
            snapshot.Index.Artifacts = [first, second];
            var staged = await RouterRuleSetStore.StageAsync(documentStore,
                new Dictionary<string, string> { [hash] = compiledPath }, default);
            Assert.Empty((await store.LoadAsync(default)).Artifacts);
            await RouterRuleSetStore.SaveAsync(documentStore, snapshot, staged, [], default);
            File.Delete(compiledPath);

            var cache = Path.Combine(root.FullName, "other-node");
            var indexOnOtherNode = await store.LoadAsync(default);
            indexOnOtherNode.Artifacts.Select(artifact => artifact.Tag).Should().Equal(first.Tag, second.Tag);
            var materialized = await store.MaterializeAsync(indexOnOtherNode.Artifacts[0], cache, default,
                indexOnOtherNode.BlobIds[hash]);
            (await File.ReadAllBytesAsync(materialized)).Should().Equal(bytes);
            materialized.Should().Be(Path.Combine(cache, hash + ".srs"));
            await File.WriteAllBytesAsync(materialized, new byte[bytes.Length]);
            (await store.MaterializeAsync(indexOnOtherNode.Artifacts[1], cache, default,
                indexOnOtherNode.BlobIds[hash])).Should().Be(materialized);
            (await File.ReadAllBytesAsync(materialized)).Should().Equal(bytes);

            snapshot = await RouterRuleSetStore.LoadSnapshotAsync(documentStore, default);
            snapshot.Index.Artifacts = [second];
            await RouterRuleSetStore.SaveAsync(documentStore, snapshot, null, [hash], default);
            File.Delete(materialized);
            (await File.ReadAllBytesAsync(await store.MaterializeAsync(second, cache, default,
                snapshot.Index.BlobIds[hash]))).Should().Equal(bytes);

            snapshot = await RouterRuleSetStore.LoadSnapshotAsync(documentStore, default);
            snapshot.Index.Artifacts = [];
            await RouterRuleSetStore.SaveAsync(documentStore, snapshot, null, [hash], default);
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
    public async Task Startup_indexes_default_catalogs_with_router_disabled() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        using var root = new TemporaryRuleSetDirectory();
        using var handler = new CatalogHandler();
        var synchronizer = Synchronizer(documentStore, new RecordingRuleSetCli(), handler);

        await synchronizer.ReconcileAsync(Guid.NewGuid(), root.Path, default);

        var index = await synchronizer.GetRuleSetIndexAsync();
        Assert.Equal(2, index.Sources.Count);
        Assert.All(index.Sources, status => Assert.Equal(RouterRuleSetSourceSyncState.Synced, status.State));
        Assert.Equal(["geoip:test", "geosite:test"], index.Sources.SelectMany(status => status.Tags)
            .Select(tag => tag.Tag).Order().ToArray());
        Assert.Empty(index.Artifacts);
    }

    [RavenServerFact]
    public async Task Idle_reconcile_uses_the_local_snapshot_until_cleanup_is_needed() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        using var root = new TemporaryRuleSetDirectory();
        var source = Inline("used");
        var (node, _) = await SeedAsync(documentStore, [source], "ruleset:used");
        var observedStore = DispatchProxy.Create<IDocumentStore, TopologyObservingStore>();
        var observer = (TopologyObservingStore)observedStore;
        observer.Store = documentStore;
        var synchronizer = Synchronizer(observedStore, new RecordingRuleSetCli());
        await synchronizer.ReconcileAsync(node, root.Path, default);

        var synchronizedAt = DateTimeOffset.UtcNow.AddHours(-24).AddMinutes(5);
        using (var session = documentStore.OpenAsyncSession(new SessionOptions
                   { TransactionMode = TransactionMode.ClusterWide })) {
            var index = await session.LoadAsync<EntityRouterRuleSetIndex>(EntityRouterRuleSetIndex.DocumentId);
            index.Sources = [Assert.Single(index.Sources) with { LastSyncedAt = synchronizedAt }];
            await session.SaveChangesAsync();
        }

        var lookups = observer.TopologyLookups;

        Assert.Equal(synchronizedAt.AddHours(24), await synchronizer.ReconcileAsync(node, root.Path, default));
        Assert.Equal(lookups, observer.TopologyLookups);

        using (var session = documentStore.OpenAsyncSession(new SessionOptions
                   { TransactionMode = TransactionMode.ClusterWide })) {
            var config =
                await session.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId);
            Assert.Single(config.Router.RuleSetSources).Enabled = false;
            await session.SaveChangesAsync();
        }

        await synchronizer.ReconcileAsync(node, root.Path, default);

        Assert.Empty((await synchronizer.GetRuleSetIndexAsync()).Sources);
    }

    [RavenServerFact]
    public async Task Failed_source_is_released_for_another_online_node() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        using var root = new TemporaryRuleSetDirectory();
        var source = Inline("used");
        var (a, b) = await SeedAsync(documentStore, [source], "ruleset:used", true);
        var first = Synchronizer(documentStore, new RecordingRuleSetCli { Failure = Failure("compile A") });
        var second = Synchronizer(documentStore, new RecordingRuleSetCli());

        await first.ReconcileAsync(a, root.Path, default);
        var index = await first.GetRuleSetIndexAsync();
        var pending = Assert.Single(index.Sources);
        Assert.Equal(RouterRuleSetSourceSyncState.Pending, pending.State);
        var nodeError = Assert.Single(pending.NodeErrors);
        Assert.Equal(a, nodeError.NodeId);
        Assert.Contains("InvalidDataException: compile A", nodeError.ErrorDetails);
        Assert.Contains("IOException: disk detail", nodeError.ErrorDetails);
        Assert.DoesNotContain("sensitive-value", nodeError.ErrorDetails);
        Assert.Empty((await new RouterRuleSetStore(documentStore).LoadAsync(default)).Leases);

        await second.ReconcileAsync(b, root.Path, default);
        var published = await second.GetRuleSetIndexAsync();
        var synced = Assert.Single(published.Sources);
        Assert.Equal(RouterRuleSetSourceSyncState.Synced, synced.State);
        Assert.Equal(b, synced.LastSucceededNodeId);
        Assert.Empty(synced.NodeErrors);
        Assert.Equal("used", Assert.Single(published.Artifacts).Tag);
        Assert.Single(await second.MaterializeAsync([source], root.Path, References("ruleset:used"), default));
    }

    [RavenServerFact]
    public async Task Exhausting_online_nodes_backs_off_and_retains_the_cached_artifact() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        using var root = new TemporaryRuleSetDirectory();
        var source = Inline("used");
        var (a, b) = await SeedAsync(documentStore, [source], "ruleset:used", true);
        var cli = new RecordingRuleSetCli();
        var first = Synchronizer(documentStore, cli);
        var second = Synchronizer(documentStore, new RecordingRuleSetCli { Failure = Failure("compile B") });
        await first.ReconcileAsync(a, root.Path, default);
        var cachedIndex = await first.GetRuleSetIndexAsync();
        var cached = Assert.Single(cachedIndex.Artifacts);
        var queued = await first.QueueRefreshAsync(new RouterRuleSetRefreshRequest { SourceId = source.Id }, default);
        Assert.True(queued.Queued);
        Assert.Equal(1, queued.QueuedSources);
        Assert.Single(cli.CompiledSources);

        cli.Failure = Failure("compile A");
        await first.ReconcileAsync(a, root.Path, default);
        await second.ReconcileAsync(b, root.Path, default);
        var failedIndex = await first.GetRuleSetIndexAsync();
        var failed = Assert.Single(failedIndex.Sources);
        Assert.Equal(RouterRuleSetSourceSyncState.Failed, failed.State);
        Assert.Contains("compile B", failed.Error);
        Assert.Contains("A: InvalidDataException: compile A", failed.ErrorDetails);
        Assert.Contains("B: InvalidDataException: compile B", failed.ErrorDetails);
        Assert.Equal([a, b], failed.NodeErrors.Select(item => item.NodeId));
        Assert.InRange(failed.NextRetryAt!.Value - DateTimeOffset.UtcNow, TimeSpan.FromMinutes(14),
            TimeSpan.FromMinutes(15));
        Assert.Equal(cached.Sha256, Assert.Single(failedIndex.Artifacts).Sha256);
        Assert.Equal("used", Assert.Single(failed.Tags).Tag);
        Assert.Single(await first.MaterializeAsync([source], root.Path, References("ruleset:used"), default));
        await first.ReconcileAsync(a, root.Path, default);
        Assert.Equal(2, cli.CompiledSources.Count);
        Assert.True((await first.QueueRefreshAsync(new RouterRuleSetRefreshRequest { FailedOnly = true }, default))
            .Queued);
        var pending = Assert.Single((await first.GetRuleSetIndexAsync()).Sources);
        Assert.Equal(RouterRuleSetSourceSyncState.Pending, pending.State);
        Assert.Empty(pending.NodeErrors);
        Assert.Null(pending.NextRetryAt);
    }

    [RavenServerFact]
    public async Task Concurrent_source_commits_merge_statuses_and_attachments() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        using var root = new TemporaryRuleSetDirectory();
        var sources = new[] { Inline("one"), Inline("two") };
        const string targets = "ruleset:one\nruleset:two";
        var (a, _) = await SeedAsync(documentStore, sources, targets);
        var bothCompiling = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = 0;
        var cli = new RecordingRuleSetCli {
            BeforeCompile = async () => {
                if (Interlocked.Increment(ref started) == 2) bothCompiling.TrySetResult();
                await bothCompiling.Task.WaitAsync(TimeSpan.FromSeconds(10));
            }
        };
        var synchronizer = Synchronizer(documentStore, cli);

        await synchronizer.ReconcileAsync(a, root.Path, default);

        var index = await synchronizer.GetRuleSetIndexAsync();
        Assert.Equal(2, index.Sources.Count);
        Assert.All(index.Sources, status => Assert.Equal(RouterRuleSetSourceSyncState.Synced, status.State));
        Assert.Equal(["one", "two"], index.Artifacts.Select(item => item.Tag).Order().ToArray());
        Assert.Equal(2, (await synchronizer.MaterializeAsync(sources, root.Path, References(targets), default)).Count);
    }

    [RavenServerFact]
    public async Task Missing_tags_and_unavailable_attachments_do_not_discard_other_artifacts() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        using var root = new TemporaryRuleSetDirectory();
        var sources = new[] { Inline("one"), Inline("two") };
        const string targets = "ruleset:one\nruleset:two\nruleset:missing\nruleset:two@invalid";
        var (a, _) = await SeedAsync(documentStore, sources, targets);
        var synchronizer = Synchronizer(documentStore, new RecordingRuleSetCli());
        await synchronizer.ReconcileAsync(a, root.Path, default);
        var index = await new RouterRuleSetStore(documentStore).LoadAsync(default);
        var artifact = index.Artifacts.Single(item => item.Tag == "one");
        using (var session = documentStore.OpenAsyncSession()) {
            session.Advanced.Attachments.Delete(index.BlobIds[artifact.Sha256], "data");
            await session.SaveChangesAsync();
        }

        var unavailable = 0;
        var orphan = Path.Combine(root.Path, new string('a', 64) + ".srs");
        await File.WriteAllTextAsync(orphan, "old artifact");
        File.SetLastWriteTimeUtc(orphan, DateTime.UtcNow.AddDays(-2));
        var materialized = await synchronizer.MaterializeAsync(sources, root.Path, References(targets), default,
            () => unavailable++);

        Assert.Equal("two", Assert.Single(materialized).Tag);
        Assert.Equal(1, unavailable);
        Assert.False(File.Exists(orphan));
    }

    [RavenServerFact]
    public async Task Index_compare_and_swap_rejects_a_stale_snapshot() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        var snapshot = await RouterRuleSetStore.LoadSnapshotAsync(documentStore, default);
        var stale = await RouterRuleSetStore.LoadSnapshotAsync(documentStore, default);
        snapshot.Index.RefreshGeneration = 1;
        await RouterRuleSetStore.SaveAsync(documentStore, snapshot, null, [], default);
        await Assert.ThrowsAsync<ConcurrencyException>(() =>
            RouterRuleSetStore.SaveAsync(documentStore, stale, null, [], default));
    }

    [RavenServerFact]
    public async Task Pruning_rejects_a_configuration_that_reenabled_the_source_after_the_snapshot() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var documentStore = await fixture.CreateStoreAsync();
        using var root = new TemporaryRuleSetDirectory();
        var source = Inline("used");
        var (node, _) = await SeedAsync(documentStore, [source], "ruleset:used");
        var synchronizer = Synchronizer(documentStore, new RecordingRuleSetCli());
        await synchronizer.ReconcileAsync(node, root.Path, default);
        await SetEnabledAsync(false);
        var stale = await RouterRuleSetStore.LoadSnapshotAsync(documentStore, default);
        var artifact = Assert.Single(stale.Index.Artifacts);
        stale.Index.Artifacts = [];
        stale.Index.ContentGeneration++;
        await SetEnabledAsync(true);

        await Assert.ThrowsAsync<ConcurrencyException>(() => RouterRuleSetStore.SaveAsync(documentStore, stale,
            null, [artifact.Sha256], default, true));
        Assert.Single(await synchronizer.MaterializeAsync([source], root.Path, References("ruleset:used"), default));

        async Task SetEnabledAsync(bool value) {
            using var session = documentStore.OpenAsyncSession(new SessionOptions {
                TransactionMode = TransactionMode.ClusterWide
            });
            var config =
                await session.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId);
            Assert.Single(config.Router.RuleSetSources).Enabled = value;
            await session.SaveChangesAsync();
        }
    }

    private static RouterRuleSetSynchronizer Synchronizer(IDocumentStore documentStore, RecordingRuleSetCli cli,
        HttpMessageHandler? handler = null) {
        return new RouterRuleSetSynchronizer(new RouterRuleSetStore(documentStore),
            new RouterRuleSetSourcePreparer(handler is null ? null! : new TestHttpClientFactory(handler), cli),
            NullLogger<RouterRuleSetSynchronizer>.Instance);
    }

    private static RouterRuleSetSource Inline(string tag) {
        return new RouterRuleSetSource {
            Name = tag, Kind = RouterRuleSetSourceKind.Inline, TagName = tag, InlineContent = $"{tag}.test"
        };
    }

    private static IReadOnlyList<RouterRuleSetReference> References(string targets) {
        return RouterRuleTargetParser.Parse(targets).RuleSetReferences;
    }

    private static InvalidDataException Failure(string message) {
        return new InvalidDataException(message, new IOException("disk detail; token=sensitive-value"));
    }

    private static async Task<(Guid A, Guid B)> SeedAsync(IDocumentStore store, RouterRuleSetSource[] sources,
        string targets, bool twoNodes = false) {
        using var session = store.OpenAsyncSession();
        var configuration = new EntityGlobalConfiguration();
        configuration.Router.Enabled = true;
        configuration.Router.RuleSetSources = [.. sources];
        configuration.Router.Rules = [new RouterRule { Enabled = true, TargetsText = targets }];
        await session.StoreAsync(configuration, configuration.Id);
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        await AddNodeAsync(a, "A", 1);
        if (twoNodes) await AddNodeAsync(b, "B", 2);
        await session.SaveChangesAsync();
        return (a, b);

        async Task AddNodeAsync(Guid id, string name, int number) {
            var node = new EntityClusterNode { NodeId = id, Name = name, Id = $"EntityClusterNodes/{number}" };
            await session.StoreAsync(node, node.Id);
            var heartbeat = new EntityNodeRuntimeState {
                Id = NodeStatusReporter.GetStateId(id), NodeId = id, InstanceId = "test",
                HeartbeatAt = DateTimeOffset.UtcNow
            };
            await session.StoreAsync(heartbeat, heartbeat.Id);
        }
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

    private class TopologyObservingStore : DispatchProxy {
        public IDocumentStore Store { get; set; } = null!;
        public int TopologyLookups { get; private set; }

        protected override object? Invoke(MethodInfo? method, object?[]? args) {
            if (method?.Name == "get_Maintenance") TopologyLookups++;
            return method!.Invoke(Store, args);
        }
    }

    private sealed class CatalogHandler : HttpMessageHandler {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) {
            var content = request.RequestUri!.AbsolutePath.EndsWith("/test-tree", StringComparison.Ordinal)
                ? """{"tree":[{"path":"test.srs","type":"blob"}]}"""
                : """{"tree":[{"path":"geo","type":"tree","sha":"geo"},{"path":"geosite","type":"tree","sha":"test-tree"},{"path":"geoip","type":"tree","sha":"test-tree"}]}""";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(content) });
        }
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
        public Exception? Failure { get; set; }
        public Func<Task>? BeforeCompile { get; set; }
        public ConcurrentBag<string> CompiledSources { get; } = [];

        public Task DecompileAsync(string input, string output, CancellationToken token) {
            return File.WriteAllTextAsync(output, File.ReadAllText(input)[3..], token);
        }

        public async Task CompileAsync(string input, string output, CancellationToken cancellationToken) {
            var source = await File.ReadAllTextAsync(input, cancellationToken);
            CompiledSources.Add(source);
            if (BeforeCompile is { } beforeCompile) await beforeCompile();
            if (Failure is { } failure) throw failure;
            await File.WriteAllTextAsync(output, "SRS" + source, cancellationToken);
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