using System.Text.Json;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Entities;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class ExternalProxyServiceTests(RavenServerFixture server) : IClassFixture<RavenServerFixture> {
    [RavenServerFact]
    public async Task Imports_lists_loads_reimports_and_deletes_external_proxy() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var service = new ExternalProxyService(store);
        var firstInput = "vless://uuid-one@first.example:443?security=tls#first";
        var imported =
            await service.ImportAsync(new ExternalProxyImportRequest { Name = " First ", Input = firstInput },
                timeout.Token);
        Assert.Equal("First", imported.Name);

        var list = await service.ListAsync(timeout.Token);
        var listed = Assert.Single(list);
        Assert.Equal(imported.Id, listed.Id);
        Assert.DoesNotContain("OutboundJson", JsonSerializer.Serialize(list));

        var loaded = Assert.Single(await service.LoadAsync([imported.Id, Guid.NewGuid(), imported.Id], timeout.Token));
        Assert.Equal("first.example", loaded.Value.Server);
        Assert.Contains("uuid-one", loaded.Value.OutboundJson);

        var reimported = await service.ReimportAsync(imported.Id,
            new ExternalProxyImportRequest
                { Name = "Updated", Input = "vless://uuid-two@second.example:8443?security=tls#second" },
            timeout.Token);
        Assert.Equal(imported.Id, reimported.Id);
        Assert.Equal("Updated", reimported.Name);
        var updated = Assert.Single(await service.LoadAsync([imported.Id], timeout.Token)).Value;
        Assert.Equal("second.example", updated.Server);
        Assert.Equal(8443, updated.ServerPort);
        Assert.Contains("uuid-two", updated.OutboundJson);

        await service.DeleteAsync(imported.Id, timeout.Token);
        Assert.Empty(await service.ListAsync(timeout.Token));
    }

    [RavenServerFact]
    public async Task Cannot_delete_proxy_referenced_by_router_exit() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var service = new ExternalProxyService(store);
        var imported = await service.ImportAsync(new ExternalProxyImportRequest {
            Input = "socks5://proxy.example:1080"
        }, timeout.Token);
        using (var session = store.OpenAsyncSession()) {
            var configuration = new EntityGlobalConfiguration();
            configuration.Router.Exits.Add(new RouterExit {
                Name = "external", Target = new ExternalProxyExitTarget { ExternalProxyId = imported.Id }
            });
            await session.StoreAsync(configuration);
            await session.SaveChangesAsync(timeout.Token);
        }

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.DeleteAsync(imported.Id, timeout.Token));
        Assert.Single(await service.ListAsync(timeout.Token));
    }
}