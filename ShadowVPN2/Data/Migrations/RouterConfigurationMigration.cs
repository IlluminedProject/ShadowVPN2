using Newtonsoft.Json.Linq;
using Raven.Client.Documents.Session;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities;
using ShadowVPN2.Infrastructure.RavenDb.Migrations;

namespace ShadowVPN2.Data.Migrations;

public sealed class RouterConfigurationMigration : IRavenMigration {
    public int Version => 5;
    public string Description => "Initialize router configuration";

    public async Task ApplyAsync(IAsyncDocumentSession session, CancellationToken cancellationToken) {
        var document = await session.LoadAsync<JObject>(
            EntityGlobalConfiguration.ConfigurationDocumentId, cancellationToken);
        if (document is null || document.ContainsKey("Router"))
            return;

        document["Router"] = JObject.FromObject(new RouterConfiguration());
        await session.SaveChangesAsync(cancellationToken);
    }
}