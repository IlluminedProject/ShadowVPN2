using System.Text.Json;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Entities.Routing;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class WarpAccountServiceTests(RavenServerFixture server) : IClassFixture<RavenServerFixture> {
    [RavenServerFact]
    public async Task Imports_warpscout_account_and_keeps_secrets_internal() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var service = new WarpAccountService(store);
        const string json = """
                            {
                              "id": "provider-account-test",
                              "token": "access-token-test",
                              "private_key": "wg-private-test",
                              "peer_public_key": "wg-peer-test",
                              "ipv4": "192.0.2.10/32",
                              "ipv6": "2001:db8::10/128",
                              "reserved": [1, 2, 3],
                              "masque": {
                                "id": "ignored-masque-id",
                                "token": "ignored-masque-token",
                                "private_key": "masque-private-test",
                                "peer_public_key": "masque-peer-test",
                                "ipv4": "192.0.2.11",
                                "ipv6": "2001:db8::11"
                              }
                            }
                            """;

        var summary = await service.ImportWarpScoutAccountJsonAsync(" WARP test ", json, timeout.Token);
        var loaded = await service.LoadAsync([summary.Id, Guid.NewGuid(), summary.Id], timeout.Token);
        var (id, account) = Assert.Single(loaded);

        Assert.Equal(summary.Id, id);
        Assert.Equal("WARP test", account.Name);
        Assert.Equal("provider-account-test", account.AccountId);
        Assert.Equal("access-token-test", account.AccessToken);
        Assert.Equal("wg-private-test", account.WireGuardPrivateKey);
        Assert.Equal("wg-peer-test", account.WireGuardPeerPublicKey);
        Assert.Equal("192.0.2.10/32", account.WireGuardIpv4);
        Assert.Equal("2001:db8::10/128", account.WireGuardIpv6);
        Assert.Equal([1, 2, 3], account.WireGuardReserved);
        Assert.Equal("masque-private-test", account.MasquePrivateKey);
        Assert.Equal("masque-peer-test", account.MasquePeerPublicKey);
        Assert.Equal("192.0.2.11", account.MasqueIpv4);
        Assert.Equal("2001:db8::11", account.MasqueIpv6);
        AssertSummaryIsSecretFree(summary);
        AssertSummaryIsSecretFree(await service.GetAsync(summary.Id, timeout.Token));
        AssertSummaryIsSecretFree(Assert.Single(await service.ListAsync(timeout.Token)));
    }

    [RavenServerFact]
    public async Task Save_upsert_and_delete_operate_on_hidden_entities() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var service = new WarpAccountService(store);
        var id = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var account = new EntityWarpAccount {
            Id = $"WarpAccounts/{id:D}",
            Name = "Saved",
            CreatedAt = now,
            UpdatedAt = now,
            AccessToken = "secret-token",
            WireGuardPrivateKey = "secret-private",
            WireGuardPeerPublicKey = "public-peer"
        };

        var saved = await service.SaveAsync(account, timeout.Token);
        AssertSummaryIsSecretFree(saved);
        account.Name = "Updated";
        account.UpdatedAt = now.AddMinutes(1);
        var updated = await service.UpsertAsync(account, timeout.Token);
        Assert.Equal("Updated", updated.Name);
        Assert.Equal("secret-token", (await service.LoadAsync([id], timeout.Token))[id].AccessToken);

        await service.DeleteAsync(account, timeout.Token);

        Assert.Empty(await service.LoadAsync([id], timeout.Token));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => service.GetAsync(id, timeout.Token));
    }

    [RavenServerFact]
    public async Task Import_accepts_missing_optional_reserved_and_masque() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var service = new WarpAccountService(store);
        const string json = """
                            {
                              "id": "provider-account-test",
                              "token": "access-token-test",
                              "private_key": "wg-private-test",
                              "peer_public_key": "wg-peer-test",
                              "ipv4": "192.0.2.10/32",
                              "ipv6": "2001:db8::10/128"
                            }
                            """;

        var summary = await service.ImportWarpScoutAccountJsonAsync("WireGuard only", json, timeout.Token);
        var account = (await service.LoadAsync([summary.Id], timeout.Token))[summary.Id];

        Assert.Null(account.WireGuardReserved);
        Assert.Null(account.MasquePrivateKey);
        Assert.True(summary.HasWireGuard);
        Assert.False(summary.HasMasque);
        AssertSummaryIsSecretFree(summary);
    }

    private static void AssertSummaryIsSecretFree(WarpAccountSummaryResponse summary) {
        var serialized = JsonSerializer.Serialize(summary, JsonSerializerOptions.Web);
        Assert.DoesNotContain("token", serialized, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("private", serialized, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("peerPublicKey", serialized, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("accountId", serialized, StringComparison.OrdinalIgnoreCase);
        using var json = JsonDocument.Parse(serialized);
        Assert.Equal(new[] {
            "createdAt", "hasMasque", "hasWireGuard", "id", "masqueIpv4", "masqueIpv6", "name", "updatedAt",
            "wireGuardIpv4", "wireGuardIpv6"
        }, json.RootElement.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal));
    }
}