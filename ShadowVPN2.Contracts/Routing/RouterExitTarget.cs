using System.Text.Json.Serialization;

namespace ShadowVPN2.Contracts.Routing;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "$type")]
[JsonDerivedType(typeof(LocalDirectExitTarget), "local-direct")]
[JsonDerivedType(typeof(LocalWarpExitTarget), "local-warp")]
[JsonDerivedType(typeof(ExternalProxyExitTarget), "external-proxy")]
public abstract class RouterExitTarget {
    public RouterRuleNodeScope NodeScope { get; set; } = RouterRuleNodeScope.All;
    public List<Guid> NodeIds { get; set; } = [];
}