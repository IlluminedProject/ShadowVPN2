namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRoute {
    public RouterRouteKind Kind { get; set; } = RouterRouteKind.Local;
    public Guid? TargetId { get; set; }
    public RouterFailureAction FailureAction { get; set; } = RouterFailureAction.Block;
    public Guid? BackupGroupId { get; set; }
}