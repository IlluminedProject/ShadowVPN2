using System.Text.Json.Serialization;

namespace ShadowVPN2.Contracts.Routing;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "$type")]
[JsonDerivedType(typeof(NodeExitTarget), "node")]
[JsonDerivedType(typeof(LocalDirectExitTarget), "local-direct")]
[JsonDerivedType(typeof(WarpWireGuardExitTarget), "warp-wireguard")]
[JsonDerivedType(typeof(WarpMasqueExitTarget), "warp-masque")]
public abstract class RouterExitTarget;