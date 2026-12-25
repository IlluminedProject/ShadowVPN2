namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterPolicyTier {
    public List<string> Include { get; set; } = [];
    public List<string> Exclude { get; set; } = [];
    public RouterPolicyTierMode Mode { get; set; } = RouterPolicyTierMode.UrlTest;
    public RouterPolicyMeshStrategy MeshStrategy { get; set; } = RouterPolicyMeshStrategy.LocalFirst;
}