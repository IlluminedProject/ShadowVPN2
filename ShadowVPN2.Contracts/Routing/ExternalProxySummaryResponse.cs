namespace ShadowVPN2.Contracts.Routing;

public sealed class ExternalProxySummaryResponse {
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Protocol { get; set; } = string.Empty;
    public string? Server { get; set; }
    public int? ServerPort { get; set; }
    public string? Transport { get; set; }
    public string? Security { get; set; }
    public string? SourceTag { get; set; }
    public string SourceFormat { get; set; } = string.Empty;
    public List<string> Warnings { get; set; } = [];
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}