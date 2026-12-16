using Raven.Client.Documents;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using SessionOptions = Raven.Client.Documents.Session.SessionOptions;

namespace ShadowVPN2.Data.Routing;

public sealed class ExternalProxyService(IDocumentStore documentStore) {
    private const string DocumentPrefix = "ExternalProxies/";

    public async Task<IReadOnlyList<ExternalProxySummaryResponse>> ListAsync(
        CancellationToken cancellationToken = default) {
        using var session = documentStore.OpenAsyncSession(new SessionOptions { NoTracking = true });
        var proxies = await session.Advanced.LoadStartingWithAsync<EntityExternalProxy>(DocumentPrefix,
            pageSize: int.MaxValue, token: cancellationToken);
        return proxies.OrderBy(proxy => proxy.Name, StringComparer.OrdinalIgnoreCase)
            .Select(ToSummary)
            .ToArray();
    }

    public async Task<IReadOnlyDictionary<Guid, EntityExternalProxy>> LoadAsync(IEnumerable<Guid> ids,
        CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(ids);
        using var session = documentStore.OpenAsyncSession(new SessionOptions { NoTracking = true });
        var proxies = await session.LoadAsync<EntityExternalProxy>(ids.Select(GetDocumentId), cancellationToken);
        var result = new Dictionary<Guid, EntityExternalProxy>(proxies.Count);
        foreach (var proxy in proxies.Values) {
            if (proxy is not null)
                result.TryAdd(ParseId(proxy.Id), proxy);
        }

        return result;
    }

    public ExternalProxyPreviewResponse Preview(ExternalProxyPreviewRequest request) {
        ArgumentNullException.ThrowIfNull(request);
        var result = ExternalProxyParser.Parse(request.Input);
        return new ExternalProxyPreviewResponse {
            DetectedFormat = result.DetectedFormat,
            Candidates = result.Candidates.Select((candidate, index) => new ExternalProxyPreviewCandidate {
                Index = index,
                SuggestedName = candidate.SuggestedName,
                SourceTag = candidate.SourceTag,
                Protocol = candidate.Protocol,
                Server = candidate.Server,
                ServerPort = candidate.ServerPort,
                Transport = candidate.Transport,
                Security = candidate.Security,
                Warnings = [.. candidate.Warnings]
            }).ToList(),
            Warnings = [.. result.Warnings]
        };
    }

    public async Task<ExternalProxySummaryResponse> ImportAsync(ExternalProxyImportRequest request,
        CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(request);
        var result = ExternalProxyParser.Parse(request.Input);
        var candidate = SelectCandidate(result, request.CandidateIndex);
        var now = DateTimeOffset.UtcNow;
        var entity = new EntityExternalProxy {
            Id = GetDocumentId(Guid.NewGuid()),
            Name = ResolveImportedName(request.Name, candidate.SuggestedName),
            Protocol = candidate.Protocol,
            Server = candidate.Server,
            ServerPort = candidate.ServerPort,
            Transport = candidate.Transport,
            Security = candidate.Security,
            SourceTag = candidate.SourceTag,
            SourceFormat = result.DetectedFormat,
            OutboundJson = candidate.OutboundJson,
            Warnings = [.. candidate.Warnings],
            CreatedAt = now,
            UpdatedAt = now
        };

        using var session = documentStore.OpenAsyncSession();
        await session.StoreAsync(entity, cancellationToken);
        await session.SaveChangesAsync(cancellationToken);
        return ToSummary(entity);
    }

    public async Task<ExternalProxySummaryResponse> ReimportAsync(Guid id, ExternalProxyImportRequest request,
        CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(request);
        using var session = documentStore.OpenAsyncSession();
        var entity = await session.LoadAsync<EntityExternalProxy>(GetDocumentId(id), cancellationToken)
                     ?? throw new KeyNotFoundException("External proxy not found");
        var result = ExternalProxyParser.Parse(request.Input);
        var candidate = SelectCandidate(result, request.CandidateIndex);

        if (!string.IsNullOrWhiteSpace(request.Name))
            entity.Name = request.Name.Trim();
        else if (string.IsNullOrWhiteSpace(entity.Name))
            entity.Name = candidate.SuggestedName;
        entity.Protocol = candidate.Protocol;
        entity.Server = candidate.Server;
        entity.ServerPort = candidate.ServerPort;
        entity.Transport = candidate.Transport;
        entity.Security = candidate.Security;
        entity.SourceTag = candidate.SourceTag;
        entity.SourceFormat = result.DetectedFormat;
        entity.OutboundJson = candidate.OutboundJson;
        entity.Warnings = [.. candidate.Warnings];
        entity.UpdatedAt = DateTimeOffset.UtcNow;

        await session.SaveChangesAsync(cancellationToken);
        return ToSummary(entity);
    }

    public async Task DeleteAsync(Guid id, CancellationToken cancellationToken = default) {
        using var session = documentStore.OpenAsyncSession();
        var documentId = GetDocumentId(id);
        var entity = await session.LoadAsync<EntityExternalProxy>(documentId, cancellationToken)
                     ?? throw new KeyNotFoundException("External proxy not found");
        var configuration = await session.LoadAsync<EntityGlobalConfiguration>(
            EntityGlobalConfiguration.ConfigurationDocumentId, cancellationToken);
        if (configuration?.Router.Exits.Any(exit =>
                exit.Target is ExternalProxyExitTarget target && target.ExternalProxyId == id) == true)
            throw new InvalidOperationException("External proxy is referenced by one or more router exits");

        session.Delete(entity);
        await session.SaveChangesAsync(cancellationToken);
    }

    private static ParsedExternalProxyCandidate SelectCandidate(ExternalProxyParseResult result, int? candidateIndex) {
        if (result.Candidates.Count > 1 && candidateIndex is null) {
            throw new ArgumentException("CandidateIndex is required when multiple proxy candidates are available.",
                nameof(candidateIndex));
        }

        var index = candidateIndex ?? 0;
        if (index < 0 || index >= result.Candidates.Count) {
            throw new ArgumentException("CandidateIndex is outside the available proxy candidate range.",
                nameof(candidateIndex));
        }

        return result.Candidates[index];
    }

    private static string ResolveImportedName(string? requestedName, string suggestedName) {
        return string.IsNullOrWhiteSpace(requestedName) ? suggestedName : requestedName.Trim();
    }

    private static string GetDocumentId(Guid id) {
        return $"{DocumentPrefix}{id:D}";
    }

    private static Guid ParseId(string documentId) {
        return Guid.Parse(documentId.AsSpan(DocumentPrefix.Length));
    }

    private static ExternalProxySummaryResponse ToSummary(EntityExternalProxy entity) {
        return new ExternalProxySummaryResponse {
            Id = ParseId(entity.Id),
            Name = entity.Name,
            Protocol = entity.Protocol,
            Server = entity.Server,
            ServerPort = entity.ServerPort,
            Transport = entity.Transport,
            Security = entity.Security,
            SourceTag = entity.SourceTag,
            SourceFormat = entity.SourceFormat,
            Warnings = [.. entity.Warnings],
            CreatedAt = entity.CreatedAt,
            UpdatedAt = entity.UpdatedAt
        };
    }
}