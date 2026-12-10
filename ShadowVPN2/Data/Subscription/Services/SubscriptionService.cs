using Raven.Client.Documents;
using Raven.Client.Documents.Session;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Data.Certificates;
using ShadowVPN2.Data.Protocols;
using ShadowVPN2.Data.Subscription.Contributors;
using ShadowVPN2.Data.Subscription.Models.Common;
using ShadowVPN2.Data.Subscription.Models.Connections;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Proxy;

namespace ShadowVPN2.Data.Subscription.Services;

public class SubscriptionService(
    IAsyncDocumentSession session,
    NodeService nodeService,
    NodeNetworkService nodeNetworkService,
    ManagedCertificateService managedCertificateService,
    GlobalConfigurationService globalConfigService,
    FreeTurnClientIdService freeTurnClientIdService,
    IEnumerable<ISubscriptionConnectionContributor> contributors) : ISubscriptionSource {
    public async Task<SubscriptionResponse?> GetSubscriptionAsync(Guid subscriptionId,
        SubscriptionGenerationContext context) {
        var client = await session.Query<EntityClient>()
            .FirstOrDefaultAsync(c => c.SubscriptionId == subscriptionId);

        if (client is null) return null;

        var globalConfig = await globalConfigService.GetAsync();
        var nodes = await nodeService.GetNodesAsync();
        var freeTurnTransports = globalConfig.Transports
            .OfType<FreeTurnTransportSettings>()
            .Where(transport => transport.Enabled)
            .ToList();
        var protocolSubscriptions = new List<ProtocolSubscription>();

        foreach (var settings in globalConfig.Protocols.Where(p => p.Enabled)) {
            var contributor = contributors.FirstOrDefault(c =>
                c.Protocol.Equals(settings.Protocol, StringComparison.OrdinalIgnoreCase));
            if (contributor is null) continue;

            var endpoints = new List<SubscriptionEndpoint>();
            // TODO MainDomain is not filtered by node.SiteOnly; do not point a protocol or global MainDomain at a site-only node.
            var mainDomain = settings.MainDomain ?? globalConfig.MainDomain;
            if (mainDomain is { } mainName) {
                var mainHost = mainName.ToAddress();
                var mainEndpoint = await CreateEndpointAsync(
                    contributor,
                    client,
                    settings,
                    mainHost,
                    mainHost,
                    mainHost.Host,
                    true,
                    "Main", context);
                if (mainEndpoint is not null) {
                    AddTransportConnections(mainEndpoint, settings, freeTurnTransports, client, mainHost);
                    if (mainEndpoint.PublishDirectConnection || mainEndpoint.Transports.Count > 0)
                        endpoints.Add(mainEndpoint);
                }
            }

            foreach (var node in nodes.Where(n => !n.JoinSecret.HasValue && !n.SiteOnly)) {
                var publicHost = await nodeNetworkService.GetManagementHostAsync(node);
                if (!publicHost.HasValue) continue;
                var host = publicHost.Value;
                var nodeHost = node.Domain ?? host.Host;
                var certificate = managedCertificateService.GetForDomain(nodeHost) ??
                                  managedCertificateService.GetForNode(node.NodeId);
                var sni = certificate?.Domains.Contains(nodeHost) == true
                    ? nodeHost
                    : certificate?.Domains.Count > 0
                        ? certificate.Domains[0]
                        : host.Host;
                var nodeEndpoint = await CreateEndpointAsync(
                    contributor,
                    client,
                    settings,
                    host,
                    host,
                    sni,
                    false,
                    string.IsNullOrWhiteSpace(node.Name) ? host.ToString() : node.Name, context);
                if (nodeEndpoint is not null) {
                    AddTransportConnections(nodeEndpoint, settings, freeTurnTransports, client, host);
                    if (nodeEndpoint.PublishDirectConnection || nodeEndpoint.Transports.Count > 0)
                        endpoints.Add(nodeEndpoint);
                }
            }

            if (endpoints.Count > 0) {
                protocolSubscriptions.Add(new ProtocolSubscription {
                    Protocol = settings.Protocol,
                    Endpoints = endpoints.AsReadOnly()
                });
            }
        }

        return new SubscriptionResponse {
            ClientName = client.Name,
            Protocols = protocolSubscriptions.AsReadOnly()
        };
    }

    private static async Task<SubscriptionEndpoint?> CreateEndpointAsync(
        ISubscriptionConnectionContributor contributor,
        EntityClient client,
        ProtocolGlobalSettings settings,
        HostAddress address,
        HostAddress host,
        HostName sni,
        bool isMain,
        string name, SubscriptionGenerationContext context) {
        var connection = await contributor.CreateAsync(client, settings, host.Host, sni, context);
        if (connection is null)
            return null;

        return new SubscriptionEndpoint {
            Name = name,
            Address = address,
            IsMain = isMain,
            PublishDirectConnection = settings.PublishDirectConnection,
            Connection = connection
        };
    }

    private void AddTransportConnections(
        SubscriptionEndpoint directEndpoint,
        ProtocolGlobalSettings protocol,
        IReadOnlyList<FreeTurnTransportSettings> transports,
        EntityClient client,
        HostAddress publicHost) {
        var transportConnections = directEndpoint.Transports.ToList();
        foreach (var freeTurn in transports.Where(transport => transport.ProtocolId == protocol.Id)) {
            var mode = ProtocolDefinitionMetadata.GetSocketKind(protocol);
            var relayAddress = publicHost.Host.ToAddress(freeTurn.ListenPort.ListenPort);
            var transportInfo = new FreeTurnConnectionInfo {
                Peer = relayAddress,
                ObfuscationProfile = freeTurn.ObfuscationProfile,
                ObfuscationKey = freeTurn.ObfuscationKey,
                TurnTransport = freeTurn.TurnTransport,
                Mode = mode,
                Streams = freeTurn.Streams,
                ClientId = freeTurnClientIdService.GetClientId(client.SubscriptionId)
            };
            transportConnections.Add(transportInfo);
        }

        directEndpoint.Transports = transportConnections.AsReadOnly();
    }
}