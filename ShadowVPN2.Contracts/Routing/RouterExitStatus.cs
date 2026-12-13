namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterExitStatus {
    public Guid ExitId { get; set; }
    public bool Available { get; set; }
    public int? DelayMilliseconds { get; set; }
}