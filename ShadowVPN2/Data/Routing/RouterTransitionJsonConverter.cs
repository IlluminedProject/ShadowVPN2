using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using ShadowVPN2.Data.Migrations;
using ShadowVPN2.Entities.Routing;

namespace ShadowVPN2.Data.Routing;

internal sealed class RouterTransitionJsonConverter : JsonConverter<RouterConfiguration> {
    public override RouterConfiguration ReadJson(JsonReader reader, Type objectType, RouterConfiguration? existingValue,
        bool hasExistingValue, JsonSerializer serializer) {
        var stored = JObject.Load(reader);
        if (stored.Property("Groups") is null)
            return stored.ToObject<RouterConfiguration>(serializer)!;

        var document = new JObject { ["Router"] = stored.DeepClone() };
        RouterPolicyMigration.Transform(document);
        var router = document["Router"]!.ToObject<RouterConfiguration>(serializer)!;
        router.LegacyStorage = stored;
        return router;
    }

    public override void WriteJson(JsonWriter writer, RouterConfiguration? value, JsonSerializer serializer) {
        if (value?.LegacyStorage is { } stored)
            stored.WriteTo(writer);
        else
            serializer.Serialize(writer, value);
    }
}
