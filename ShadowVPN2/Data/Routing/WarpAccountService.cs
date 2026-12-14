using System.Text.Json;
using Raven.Client.Documents;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities.Routing;
using SessionOptions = Raven.Client.Documents.Session.SessionOptions;

namespace ShadowVPN2.Data.Routing;

public sealed class WarpAccountService(IDocumentStore documentStore) {
    private const string DocumentPrefix = "WarpAccounts/";

    internal async Task<IReadOnlyList<WarpAccountSummaryResponse>> ListAsync(
        CancellationToken cancellationToken = default) {
        using var session = documentStore.OpenAsyncSession(new SessionOptions { NoTracking = true });
        var accounts = await session.Advanced.LoadStartingWithAsync<EntityWarpAccount>(DocumentPrefix,
            pageSize: int.MaxValue, token: cancellationToken);
        return accounts.Select(ToSummary).ToArray();
    }

    internal async Task<WarpAccountSummaryResponse> GetAsync(Guid id,
        CancellationToken cancellationToken = default) {
        using var session = documentStore.OpenAsyncSession(new SessionOptions { NoTracking = true });
        var account = await session.LoadAsync<EntityWarpAccount>(GetDocumentId(id), cancellationToken)
                      ?? throw new KeyNotFoundException("WARP account not found");
        return ToSummary(account);
    }

    internal async Task<WarpAccountSummaryResponse> SaveAsync(EntityWarpAccount account,
        CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(account);
        using var session = documentStore.OpenAsyncSession();
        await session.StoreAsync(account, cancellationToken);
        await session.SaveChangesAsync(cancellationToken);
        return ToSummary(account);
    }

    internal Task<WarpAccountSummaryResponse> UpsertAsync(EntityWarpAccount account,
        CancellationToken cancellationToken = default) {
        return SaveAsync(account, cancellationToken);
    }

    internal async Task DeleteAsync(EntityWarpAccount account,
        CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(account);
        using var session = documentStore.OpenAsyncSession();
        session.Delete(account.Id);
        await session.SaveChangesAsync(cancellationToken);
    }

    internal async Task<WarpAccountSummaryResponse> ImportWarpScoutAccountJsonAsync(string name, string json,
        CancellationToken cancellationToken = default) {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("WARP account name is required", nameof(name));
        ArgumentException.ThrowIfNullOrWhiteSpace(json);

        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("WARP Scout account JSON must contain an object", nameof(json));

        var now = DateTimeOffset.UtcNow;
        var account = new EntityWarpAccount {
            Id = GetDocumentId(Guid.NewGuid()),
            Name = name.Trim(),
            CreatedAt = now,
            UpdatedAt = now,
            AccountId = GetRequiredString(root, "id"),
            AccessToken = GetRequiredString(root, "token"),
            WireGuardPrivateKey = GetRequiredString(root, "private_key"),
            WireGuardPeerPublicKey = GetRequiredString(root, "peer_public_key"),
            WireGuardIpv4 = GetRequiredString(root, "ipv4"),
            WireGuardIpv6 = GetRequiredString(root, "ipv6"),
            WireGuardReserved = GetReserved(root)
        };

        if (root.TryGetProperty("masque", out var masque) && masque.ValueKind != JsonValueKind.Null) {
            if (masque.ValueKind != JsonValueKind.Object)
                throw new ArgumentException("WARP Scout masque field must contain an object", nameof(json));

            account.MasquePrivateKey = GetRequiredString(masque, "private_key");
            account.MasquePeerPublicKey = GetRequiredString(masque, "peer_public_key");
            account.MasqueIpv4 = GetRequiredString(masque, "ipv4");
            account.MasqueIpv6 = GetRequiredString(masque, "ipv6");
        }

        return await UpsertAsync(account, cancellationToken);
    }

    internal async Task<IReadOnlyDictionary<Guid, EntityWarpAccount>> LoadAsync(IEnumerable<Guid> accountIds,
        CancellationToken cancellationToken = default) {
        using var session = documentStore.OpenAsyncSession(new SessionOptions { NoTracking = true });
        var accounts = await session.LoadAsync<EntityWarpAccount>(accountIds.Select(GetDocumentId), cancellationToken);
        var result = new Dictionary<Guid, EntityWarpAccount>(accounts.Count);
        foreach (var account in accounts.Values) {
            if (account is not null)
                result.TryAdd(GetAccountId(account.Id), account);
        }

        return result;
    }

    private static string GetRequiredString(JsonElement element, string propertyName) {
        if (!element.TryGetProperty(propertyName, out var property) || property.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(property.GetString()))
            throw new ArgumentException($"WARP Scout account JSON is missing required field '{propertyName}'");
        return property.GetString()!;
    }

    private static byte[]? GetReserved(JsonElement root) {
        if (!root.TryGetProperty("reserved", out var reserved) || reserved.ValueKind == JsonValueKind.Null)
            return null;
        if (reserved.ValueKind != JsonValueKind.Array)
            throw new ArgumentException("WARP Scout reserved field must contain exactly three bytes");

        var values = reserved.EnumerateArray().ToArray();
        if (values.Length != 3 || values.Any(value => !value.TryGetByte(out _)))
            throw new ArgumentException("WARP Scout reserved field must contain exactly three bytes");
        return values.Select(value => value.GetByte()).ToArray();
    }

    private static string GetDocumentId(Guid id) {
        return $"{DocumentPrefix}{id:D}";
    }

    private static Guid GetAccountId(string documentId) {
        return Guid.Parse(documentId.AsSpan(DocumentPrefix.Length));
    }

    private static WarpAccountSummaryResponse ToSummary(EntityWarpAccount account) {
        return new WarpAccountSummaryResponse {
            Id = GetAccountId(account.Id),
            Name = account.Name,
            CreatedAt = account.CreatedAt,
            UpdatedAt = account.UpdatedAt,
            WireGuardIpv4 = account.WireGuardIpv4,
            WireGuardIpv6 = account.WireGuardIpv6,
            MasqueIpv4 = account.MasqueIpv4,
            MasqueIpv6 = account.MasqueIpv6,
            HasWireGuard = account.HasWireGuard,
            HasMasque = account.HasMasque
        };
    }
}