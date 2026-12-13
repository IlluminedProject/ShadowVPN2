namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterExit {
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public RouterExitTarget Target { get; set; } = new LocalDirectExitTarget();
}