namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterGroup {
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public List<Guid> ExitIds { get; set; } = [];
    public string? ProbeUrl { get; set; }
    public int ProbeIntervalSeconds { get; set; } = 30;
    public int ProbeTimeoutMilliseconds { get; set; } = 5000;
    public int SwitchToleranceMilliseconds { get; set; } = 50;
}