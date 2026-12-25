namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterPolicy {
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public List<RouterPolicyTier> Tiers { get; set; } = [];
    public RouterPolicyFallback Fallback { get; set; } = RouterPolicyFallback.Block;
    public string? ProbeUrlOverride { get; set; }
    public int ProbeIntervalSeconds { get; set; } = 30;
    public int ProbeTimeoutMs { get; set; } = 5000;
    public int SwitchToleranceMs { get; set; } = 50;
    public int FailThreshold { get; set; } = 2;
    public int RecoverThreshold { get; set; } = 2;
    public bool ReactiveFailover { get; set; } = true;
}