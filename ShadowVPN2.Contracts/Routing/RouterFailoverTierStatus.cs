namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterFailoverTierStatus {
    public int Index { get; set; }
    public string Mode { get; set; } = string.Empty;
    public IReadOnlyList<RouterFailoverCandidateStatus> Candidates { get; set; } = [];
}