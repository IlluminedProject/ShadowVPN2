using System.Net;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Contracts.Nodes;
using ShadowVPN2.Controllers;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Certificates;
using ShadowVPN2.Data.Cluster;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Data.Subscription;
using ShadowVPN2.Data.Subscription.Contributors;
using ShadowVPN2.Data.Subscription.Models.Connections;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Proxy;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Infrastructure;
using ShadowVPN2.Infrastructure.Configurations;
using Xunit;
using SubscriptionService = ShadowVPN2.Data.Subscription.Services.SubscriptionService;

namespace ShadowVPN2.Tests;

public sealed class NodeModesTests(RavenServerFixture fixture) : IClassFixture<RavenServerFixture> {
    [Fact]
    public void Mesh_peer_omits_endpoint_and_keepalive_when_local_node_is_listener_only() {
        var peerNode = new EntityClusterNode {
            Id = "EntityClusterNodes/2",
            NodeId = Guid.NewGuid(),
            Name = "Remote",
            AwgPublicKey = "peer-public-key"
        };

        var listenerPeer = MeshService.BuildPeer(peerNode, HostName.Parse("remote.example.com"), 51820,
            true);
        listenerPeer.PublicKey.Should().Be("peer-public-key");
        listenerPeer.AllowedIps.Should().Equal("100.64.0.12/32");
        listenerPeer.Address.Should().BeNull();
        listenerPeer.Port.Should().BeNull();
        listenerPeer.PersistentKeepaliveInterval.Should().BeNull();

        var activePeer = MeshService.BuildPeer(peerNode, HostName.Parse("remote.example.com"), 51820,
            false);
        activePeer.Address.Should().Be("remote.example.com");
        activePeer.Port.Should().Be(51820);
        activePeer.PersistentKeepaliveInterval.Should().Be(25);
    }

    [Fact]
    public void Mesh_peer_still_gets_endpoint_when_remote_peer_is_listener_only() {
        var remoteListener = new EntityClusterNode {
            Id = "EntityClusterNodes/3",
            NodeId = Guid.NewGuid(),
            Name = "Listener",
            MeshListenerOnly = true,
            AwgPublicKey = "listener-public-key"
        };

        var peer = MeshService.BuildPeer(remoteListener, HostName.Parse("203.0.113.10"), 51820,
            false);
        peer.Address.Should().Be("203.0.113.10");
        peer.Port.Should().Be(51820);
        peer.PersistentKeepaliveInterval.Should().Be(25);
    }

    [Fact]
    public void Bootstrap_mesh_peers_omit_endpoints_for_listener_only_join() {
        var peers = new[] {
            new AwgPeerInfo("key-1", "100.64.0.11", HostAddress.Parse("seed.example.com:443")),
            new AwgPeerInfo("key-2", "100.64.0.12", null)
        };
        var seeds = new[] { HostAddress.Parse("seed.example.com:443") };

        var listenerPeers =
            FirstLaunchExperienceHelpers.BuildBootstrapPeers(peers, seeds, 51820, true);
        listenerPeers.Should().HaveCount(2);
        listenerPeers.Should().AllSatisfy(peer => {
            peer.Address.Should().BeNull();
            peer.Port.Should().BeNull();
            peer.PersistentKeepaliveInterval.Should().BeNull();
        });

        var normalPeers =
            FirstLaunchExperienceHelpers.BuildBootstrapPeers(peers, seeds, 51820, false);
        normalPeers[0].Address.Should().Be("seed.example.com");
        normalPeers[0].Port.Should().Be(51820);
        normalPeers[0].PersistentKeepaliveInterval.Should().Be(25);
        normalPeers[1].Address.Should().Be("seed.example.com");
        normalPeers[1].Port.Should().Be(51820);
        normalPeers[1].PersistentKeepaliveInterval.Should().Be(25);
    }

    [RavenServerFact]
    public async Task Reserve_and_update_node_persist_modes_and_reflect_in_responses() {
        using var store = await fixture.CreateStoreAsync();
        var clusterService = new ClusterService(store, null!, null!, null!, null!, null!, null!);

        var reserved = await clusterService.ReserveNodeAsync("Edge Site", HostName.Parse("site.example.com"),
            true, true);
        reserved.MeshListenerOnly.Should().BeTrue();
        reserved.SiteOnly.Should().BeTrue();

        var localOptions = Options.Create(new LocalConfiguration
            { NodeId = reserved.NodeId, NodeNumber = reserved.Number });
        var networkService = new NodeNetworkService(store, null!, null!, localOptions,
            NullLogger<NodeNetworkService>.Instance);
        var statusReporter = new NodeStatusReporter(store, localOptions, [], null!, null!, null,
            NullLogger<NodeStatusReporter>.Instance);
        var certService = new ManagedCertificateService(store, NullLogger<ManagedCertificateService>.Instance);
        using var nodeService = new NodeService(store, localOptions, networkService, statusReporter, null!, certService,
            NullLogger<NodeService>.Instance);

        var responses = await nodeService.GetNodeResponsesAsync();
        var initial = Assert.Single(responses);
        initial.MeshListenerOnly.Should().BeTrue();
        initial.SiteOnly.Should().BeTrue();

        var updated = await nodeService.UpdateAsync(reserved.NodeId, new UpdateNodeRequest {
            Name = "Edge VPN",
            Domain = HostName.Parse("site.example.com"),
            MeshListenerOnly = false,
            SiteOnly = false
        });
        updated.Name.Should().Be("Edge VPN");
        updated.MeshListenerOnly.Should().BeFalse();
        updated.SiteOnly.Should().BeFalse();
    }

    [RavenServerFact]
    public async Task Site_only_node_disables_proxy_sing_box_and_reports_healthy_status() {
        using var store = await fixture.CreateStoreAsync();
        var nodeId = Guid.NewGuid();
        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(new EntityClusterNode {
                Id = "EntityClusterNodes/1",
                NodeId = nodeId,
                Name = "Site",
                SiteOnly = true
            });
            await session.SaveChangesAsync();
        }

        var localOptions = Options.Create(new LocalConfiguration { NodeId = nodeId, NodeNumber = 1 });
        var services = new ServiceCollection()
            .AddSingleton<IDocumentStore>(store)
            .BuildServiceProvider();
        using var globalConfigService = new GlobalConfigurationService(services,
            NullLogger<GlobalConfigurationService>.Instance);
        var certService = new ManagedCertificateService(store, NullLogger<ManagedCertificateService>.Instance);
        var processManager = new SingBoxProcessManager(NullLogger<SingBoxProcessManager>.Instance,
            Options.Create(new SingBoxOptions { BinaryPath = "nonexistent-sing-box-binary" }));
        var extension = new RecordingExtension();
        using var singBoxService = new SingBoxService(
            NullLogger<SingBoxService>.Instance,
            store,
            localOptions,
            [],
            globalConfigService,
            certService,
            processManager,
            [extension],
            null!,
            null!,
            new SingBoxRuntimeEndpoint());

        await singBoxService.InitializeModeAsync(CancellationToken.None);
        singBoxService.IsSiteOnly.Should().BeTrue();
        singBoxService.IsRunning.Should().BeFalse();

        var check = new SingBoxStatusCheck(singBoxService);
        var preStartupCheck = await check.CheckAsync(CancellationToken.None);
        preStartupCheck.Status.Should().Be(NodeCheckStatus.Healthy);
        preStartupCheck.Message.Should().Contain("site-only");

        var controller = new StatusController(singBoxService) {
            ControllerContext = new ControllerContext {
                HttpContext = new DefaultHttpContext()
            }
        };
        var statusCall = () => controller.GetStatus();
        statusCall.Should().NotThrow();

        await singBoxService.RegenerateAndApplyConfigAsync(CancellationToken.None);

        singBoxService.IsSiteOnly.Should().BeTrue();
        singBoxService.IsRunning.Should().BeFalse();
        extension.ConfiguredCount.Should().Be(1);
        extension.AppliedCount.Should().Be(1);
        extension.LastInboundsCount.Should().Be(0);
    }

    [Fact]
    public void Normal_node_with_stopped_sing_box_returns_503_from_status_controller() {
        var processManager = new SingBoxProcessManager(NullLogger<SingBoxProcessManager>.Instance,
            Options.Create(new SingBoxOptions { BinaryPath = "nonexistent-sing-box-binary" }));
        using var globalConfigService = new GlobalConfigurationService(new ServiceCollection().BuildServiceProvider(),
            NullLogger<GlobalConfigurationService>.Instance);
        var certService = new ManagedCertificateService(null!, NullLogger<ManagedCertificateService>.Instance);
        using var singBoxService = new SingBoxService(
            NullLogger<SingBoxService>.Instance,
            null!,
            Options.Create(new LocalConfiguration()),
            [],
            globalConfigService,
            certService,
            processManager,
            [],
            null!,
            null!,
            new SingBoxRuntimeEndpoint());

        var controller = new StatusController(singBoxService) {
            ControllerContext = new ControllerContext {
                HttpContext = new DefaultHttpContext()
            }
        };

        var action = () => controller.GetStatus();
        action.Should().Throw<AppException>().Which.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
    }

    [RavenServerFact]
    public async Task Site_only_node_is_excluded_from_subscriptions() {
        using var store = await fixture.CreateStoreAsync();
        var clientSubscriptionId = Guid.NewGuid();
        var vpnNodeId = Guid.NewGuid();
        var siteNodeId = Guid.NewGuid();

        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(new EntityGlobalConfiguration {
                Id = EntityGlobalConfiguration.ConfigurationDocumentId,
                Protocols = [
                    new Hysteria2GlobalSettings {
                        Id = Guid.NewGuid(),
                        Enabled = true,
                        ListenPort = new PortBinding(8443)
                    }
                ]
            });
            await session.StoreAsync(new EntityClient {
                Id = "Clients/1/1",
                UserId = "users/1",
                Name = "Phone",
                SubscriptionId = clientSubscriptionId,
                IsEnabled = true
            });
            await session.StoreAsync(new EntityClusterNode {
                Id = "EntityClusterNodes/1",
                NodeId = vpnNodeId,
                Name = "VPN Node",
                Domain = HostName.Parse("vpn.example.com"),
                SiteOnly = false
            });
            await session.StoreAsync(new EntityClusterNode {
                Id = "EntityClusterNodes/2",
                NodeId = siteNodeId,
                Name = "Site Node",
                Domain = HostName.Parse("site.example.com"),
                SiteOnly = true
            });
            await session.SaveChangesAsync();
        }

        var localOptions = Options.Create(new LocalConfiguration { NodeId = vpnNodeId, NodeNumber = 1 });
        var networkService = new NodeNetworkService(store, null!, null!, localOptions,
            NullLogger<NodeNetworkService>.Instance);
        var statusReporter = new NodeStatusReporter(store, localOptions, [], null!, null!, null,
            NullLogger<NodeStatusReporter>.Instance);
        var certService = new ManagedCertificateService(store, NullLogger<ManagedCertificateService>.Instance);
        using var nodeService = new NodeService(store, localOptions, networkService, statusReporter, null!, certService,
            NullLogger<NodeService>.Instance);
        var services = new ServiceCollection()
            .AddSingleton<IDocumentStore>(store)
            .BuildServiceProvider();
        var globalConfigService =
            new GlobalConfigurationService(services, NullLogger<GlobalConfigurationService>.Instance);
        using var querySession = store.OpenAsyncSession();
        var subscriptionService = new SubscriptionService(
            querySession,
            nodeService,
            networkService,
            certService,
            globalConfigService,
            new FreeTurnClientIdService(),
            [new FakeHysteriaContributor()]);

        var result = await subscriptionService.GetSubscriptionAsync(clientSubscriptionId,
            new SubscriptionGenerationContext(true));

        result.Should().NotBeNull();
        var protocol = Assert.Single(result!.Protocols);
        var endpoint = Assert.Single(protocol.Endpoints);
        endpoint.Name.Should().Be("VPN Node");
    }

    [RavenServerFact]
    public async Task Site_only_node_stops_freeturn_and_remains_healthy() {
        using var store = await fixture.CreateStoreAsync();
        var nodeId = Guid.NewGuid();
        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(new EntityClusterNode {
                Id = "EntityClusterNodes/1",
                NodeId = nodeId,
                Name = "Site",
                SiteOnly = true
            });
            await session.SaveChangesAsync();
        }

        var localOptions = Options.Create(new LocalConfiguration { NodeId = nodeId, NodeNumber = 1 });
        using var freeTurn = new FreeTurnService(
            store,
            localOptions,
            null!,
            new FreeTurnClientIdService(),
            Options.Create(new FreeTurnOptions { BinaryPath = "nonexistent-free-turn-binary" }),
            NullLogger<FreeTurnService>.Instance);

        await freeTurn.ReconcileAsync(CancellationToken.None);

        freeTurn.IsHealthy.Should().BeTrue();
    }

    [RavenServerFact]
    public async Task Pending_listener_node_without_domain_seeds_remote_ip_for_mesh_join() {
        using var store = await fixture.CreateStoreAsync();
        var clusterService = new ClusterService(store, null!, null!, null!, null!, null!, null!);
        var listenerNoDomain = new EntityClusterNode {
            Id = "EntityClusterNodes/2",
            NodeId = Guid.NewGuid(),
            Name = "Listener",
            MeshListenerOnly = true
        };
        var listenerWithDomain = new EntityClusterNode {
            Id = "EntityClusterNodes/3",
            NodeId = Guid.NewGuid(),
            Name = "ListenerDomain",
            Domain = HostName.Parse("listener.example.com"),
            MeshListenerOnly = true
        };
        var normalNode = new EntityClusterNode {
            Id = "EntityClusterNodes/4",
            NodeId = Guid.NewGuid(),
            Name = "Normal",
            MeshListenerOnly = false
        };

        await clusterService.SeedPendingNetworkAddressAsync(listenerNoDomain, IPAddress.Parse("::ffff:198.51.100.7"),
            CancellationToken.None);
        await clusterService.SeedPendingNetworkAddressAsync(listenerWithDomain, IPAddress.Parse("198.51.100.8"),
            CancellationToken.None);
        await clusterService.SeedPendingNetworkAddressAsync(normalNode, IPAddress.Parse("198.51.100.9"),
            CancellationToken.None);

        using var session = store.OpenAsyncSession();
        var seeded =
            await session.LoadAsync<EntityNodeNetworkStatus>(NodeNetworkService.GetStatusId(listenerNoDomain.NodeId));
        seeded.Should().NotBeNull();
        seeded!.PublicIpv4.Should().Be("198.51.100.7");

        var listenerStatus =
            await session.LoadAsync<EntityNodeNetworkStatus>(NodeNetworkService.GetStatusId(listenerWithDomain.NodeId));
        listenerStatus.Should().BeNull();
        var normalNodeStatus =
            await session.LoadAsync<EntityNodeNetworkStatus>(NodeNetworkService.GetStatusId(normalNode.NodeId));
        normalNodeStatus.Should().BeNull();
    }

    private sealed class RecordingExtension : ISingBoxExtension {
        public int ConfiguredCount { get; private set; }
        public int AppliedCount { get; private set; }
        public int LastInboundsCount { get; private set; }

        public Task ConfigureAsync(SingBoxContext context, CancellationToken cancellationToken) {
            ConfiguredCount++;
            LastInboundsCount = context.Config.Inbounds.Count;
            return Task.CompletedTask;
        }

        public Task ApplyAsync(SingBoxContext context, CancellationToken cancellationToken) {
            AppliedCount++;
            return Task.CompletedTask;
        }

        public ValueTask DisposeAsync() {
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeHysteriaContributor : ISubscriptionConnectionContributor {
        public string Protocol {
            get => "Hysteria2";
        }

        public Task<ProtocolConnectionInfo?> CreateAsync(EntityClient client, ProtocolGlobalSettings settings,
            HostName host, HostName sni, SubscriptionGenerationContext context,
            CancellationToken cancellationToken = default) {
            return Task.FromResult<ProtocolConnectionInfo?>(new Hysteria2ConnectionInfo {
                ServerAddress = host,
                PortBinding = settings.ListenPort,
                Password = "secret",
                Sni = sni
            });
        }
    }
}