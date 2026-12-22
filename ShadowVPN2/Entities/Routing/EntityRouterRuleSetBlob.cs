using ShadowVPN2.Entities.Base;

namespace ShadowVPN2.Entities.Routing;

public sealed class EntityRouterRuleSetBlob : IEntityId {
    public const string DocumentPrefix = "router/ruleset-blobs/";

    public required string Id { get; init; }
}