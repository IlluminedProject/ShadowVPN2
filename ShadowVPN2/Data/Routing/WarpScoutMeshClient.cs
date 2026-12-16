using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Infrastructure.Extensions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Cluster;
using ShadowVPN2.Entities;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Infrastructure.Configurations;

namespace ShadowVPN2.Data.Routing;

public class WarpScoutMeshClient(
    IDocumentStore documentStore,
    NodeNetworkService network,
    IOptions<LocalConfiguration> localConfiguration,
    ILogger<WarpScoutMeshClient> logger) {
    public virtual async Task<WarpAccountSummaryResponse> RegisterAsync(Guid nodeId,
        WarpAccountRegistrationRequest request,
        CancellationToken ct) {
        return await SendAsync<WarpAccountSummaryResponse>(nodeId, HttpMethod.Post,
            "accounts/register", request, ct);
    }

    public Task RescanAsync(Guid nodeId, CancellationToken ct) {
        return SendAsync<bool>(nodeId, HttpMethod.Post, "pool/rescan", null, ct);
    }

    public Task<WarpAccountSummaryResponse> ImportAccountAsync(Guid nodeId, WarpAccountImportRequest request,
        CancellationToken ct) {
        return SendAsync<WarpAccountSummaryResponse>(nodeId, HttpMethod.Post, "accounts/import", request, ct);
    }

    public virtual async Task<WarpScanStatus> StartAsync(Guid nodeId, WarpScanRequest request, CancellationToken ct) {
        return await SendAsync<WarpScanStatus>(nodeId, HttpMethod.Post, "scans", request, ct);
    }

    internal Task<WarpScanStatus> FindJunkAsync(Guid nodeId, WarpFindJunkRequest request, CancellationToken ct) {
        return SendAsync<WarpScanStatus>(nodeId, HttpMethod.Post, "find-junk", request, ct);
    }

    internal Task<WarpScanStatus> FindSniAsync(Guid nodeId, WarpFindSniRequest request, CancellationToken ct) {
        return SendAsync<WarpScanStatus>(nodeId, HttpMethod.Post, "find-sni", request, ct);
    }

    public async Task<WarpScanStatus> GetAsync(Guid nodeId, Guid scanId, CancellationToken ct) {
        return await SendAsync<WarpScanStatus>(nodeId, HttpMethod.Get, $"scans/{scanId:D}", null, ct);
    }

    public async Task<WarpScanStatus> CancelAsync(Guid nodeId, Guid scanId, CancellationToken ct) {
        return await SendAsync<WarpScanStatus>(nodeId, HttpMethod.Delete, $"scans/{scanId:D}", null, ct);
    }

    public async Task<bool> IsTrustedPeerAsync(X509Certificate2? certificate, CancellationToken ct) {
        if (certificate is null)
            return false;
        var peers = await PeerCertificateTrustService.LoadAsync(ct);
        return IsTrustedPeerCertificate(certificate, peers);
    }

    internal static bool IsTrustedPeerCertificate(X509Certificate2? certificate,
        IEnumerable<NodeCertificateTrust> peers) {
        if (certificate is null)
            return false;
        foreach (var peer in peers) {
            using var pin = X509Certificate2.CreateFromPem(peer.CertificatePem);
            if (RavenDbCertificates.MatchesPin(certificate, pin))
                return true;
        }

        return false;
    }

    private async Task<T> SendAsync<T>(Guid nodeId, HttpMethod method, string path, object? body,
        CancellationToken ct) {
        var started = Stopwatch.GetTimestamp();
        try {
            return await SendCoreAsync<T>(nodeId, method, path, body, ct);
        }
        catch (ApplicationServiceException exception) {
            // Status polling can run every second. The caller already sees polling errors.
            if (method != HttpMethod.Get) {
                logger.LogWarning(
                    "WARP mesh {Method} {Operation} to node {NodeId} failed in {ElapsedMs:F0} ms with status {StatusCode}: {Reason}",
                    method, path, nodeId, Stopwatch.GetElapsedTime(started).TotalMilliseconds,
                    (int)exception.StatusCode,
                    exception.Message);
            }

            throw new AppException((int)exception.StatusCode, exception.Message);
        }
    }

    private async Task<T> SendCoreAsync<T>(Guid nodeId, HttpMethod method, string path, object? body,
        CancellationToken ct) {
        if (nodeId == localConfiguration.Value.NodeId)
            throw new InvalidOperationException("The mesh client cannot address the local node.");
        var node = await GetNodeAsync(nodeId, ct);
        var status = await network.GetStatusAsync(nodeId, ct);
        if (status?.ManagementPort is not (>= 1 and <= 65535)) {
            throw new ApplicationServiceException(HttpStatusCode.ServiceUnavailable,
                "The target node management address is unavailable.");
        }

        using var clientCertificate = X509CertificateLoader.LoadPkcs12FromFile(
            LocalConfiguration.CertificatePfxPath.Value, null);
        var pins = await PeerCertificateTrustService.LoadAsync(ct)
            .Then(peers => peers.Select(peer => X509Certificate2.CreateFromPem(peer.CertificatePem)).ToArray());
        try {
            using var handler = new HttpClientHandler();
            handler.ClientCertificates.Add(clientCertificate);
            handler.ServerCertificateCustomValidationCallback = (message, certificate, _, _) =>
                certificate is not null && pins.Any(pin => RavenDbCertificates.MatchesPin(certificate, pin) &&
                                                           pin.MatchesHostname(message.RequestUri!.Host, false, false));
            using var http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
            var address = new Uri($"https://{node.AwgMeshIp}:{status.ManagementPort}/api/router/warp/internal/{path}");
            using var request = new HttpRequestMessage(method, address);
            if (body is not null)
                request.Content = JsonContent.Create(body);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            if (!response.IsSuccessStatusCode) {
                throw new ApplicationServiceException(response.StatusCode,
                    response.StatusCode >= HttpStatusCode.InternalServerError
                        ? "The target node could not complete WARP discovery."
                        : "The target node rejected the WARP discovery request.");
            }

            return await response.Content.ReadFromJsonAsync<T>(ct) ??
                   throw new ApplicationServiceException(HttpStatusCode.BadGateway,
                       "The target node returned an invalid WARP response.");
        }
        catch (HttpRequestException exception) {
            throw new ApplicationServiceException(HttpStatusCode.ServiceUnavailable,
                $"The target node is unavailable over the AWG mesh ({exception.HttpRequestError}).");
        }
        catch (JsonException) {
            throw new ApplicationServiceException(HttpStatusCode.BadGateway,
                "The target node returned an invalid WARP response.");
        }
        finally {
            foreach (var pin in pins) pin.Dispose();
        }
    }

    private async Task<EntityClusterNode> GetNodeAsync(Guid nodeId, CancellationToken ct) {
        using var session = documentStore.OpenAsyncSession();
        var node = await session.Query<EntityClusterNode>().FirstOrDefaultAsync(item => item.NodeId == nodeId, ct);
        return node ?? throw new ApplicationServiceException(HttpStatusCode.NotFound, "The target node was not found.");
    }
}