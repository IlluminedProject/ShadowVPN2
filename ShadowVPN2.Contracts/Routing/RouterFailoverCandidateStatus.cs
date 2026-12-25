namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterFailoverCandidateStatus {
    public string Tag { get; set; } = string.Empty;
    public string? Name { get; set; }
    public string? ViaNodeName { get; set; }
    public string Status { get; set; } = string.Empty;
    public int? DelayMilliseconds { get; set; }
    public int ConsecutiveFails { get; set; }
    public int ConsecutiveSuccesses { get; set; }
    public DateTimeOffset? LastCheckAt { get; set; }
    public string? LastError { get; set; }
}