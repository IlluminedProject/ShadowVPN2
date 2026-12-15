namespace ShadowVPN2.Contracts.Routing;

public enum NodeWarpPhase {
    Idle,
    Registering,
    DiscoveringParams,
    Scanning,
    Ready,
    Degraded,
    Failed
}