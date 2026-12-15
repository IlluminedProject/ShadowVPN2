namespace ShadowVPN2.Contracts.Routing;

public enum WarpLoadBalanceMode {
    Sticky,
    RoundRobin,
    Failover,
    LowestLatency
}