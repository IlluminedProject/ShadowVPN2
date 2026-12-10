using System.Text.Json.Serialization;

namespace ShadowVPN2.Contracts.Routing;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "$type")]
[JsonDerivedType(typeof(NodeExitTarget), "node")]
[JsonDerivedType(typeof(LocalDirectExitTarget), "local-direct")]
public abstract class RouterExitTarget;