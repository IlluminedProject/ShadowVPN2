using Newtonsoft.Json.Linq;
using Raven.Client.Documents.Session;
using ShadowVPN2.Entities;
using ShadowVPN2.Infrastructure.RavenDb.Migrations;

namespace ShadowVPN2.Data.Migrations;

public sealed class AwgHeaderNullabilityMigration : IRavenMigration {
    public int Version {
        get => 3;
    }

    public string Description {
        get => "Normalize default AmneziaWG headers to null";
    }

    public async Task ApplyAsync(IAsyncDocumentSession session, CancellationToken cancellationToken) {
        var configuration = await session.LoadAsync<JObject>(
            EntityGlobalConfiguration.ConfigurationDocumentId, cancellationToken);
        if (configuration is null)
            return;

        Normalize(configuration["AwgSettings"] as JObject);
        if (configuration["Protocols"] is JArray protocols) {
            foreach (var settings in protocols.OfType<JObject>().Where(settings =>
                         string.Equals((string?)settings["Protocol"], "WireGuard", StringComparison.OrdinalIgnoreCase)))
                Normalize(settings);
        }
    }

    private static void Normalize(JObject? settings) {
        if (settings is null) return;
        Normalize(settings, "H1", "1");
        Normalize(settings, "H2", "2");
        Normalize(settings, "H3", "3");
        Normalize(settings, "H4", "4");
    }

    private static void Normalize(JObject settings, string name, string defaultValue) {
        var value = (string?)settings[name];
        if (value is null || value == defaultValue || string.IsNullOrWhiteSpace(value))
            settings[name] = JValue.CreateNull();
    }
}