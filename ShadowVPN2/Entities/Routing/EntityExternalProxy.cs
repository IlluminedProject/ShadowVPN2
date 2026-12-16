using ShadowVPN2.Entities.Base;

namespace ShadowVPN2.Entities.Routing;

public sealed class EntityExternalProxy : IEntityId {
    public required string Name { get; set; }
    public required string Protocol { get; set; }
    public string? Server { get; set; }
    public int? ServerPort { get; set; }
    public string? Transport { get; set; }
    public string? Security { get; set; }
    public string? SourceTag { get; set; }
    public required string SourceFormat { get; set; }
    public required string OutboundJson { get; set; }
    public List<string> Warnings { get; set; } = [];
    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset UpdatedAt { get; set; }
    public required string Id { get; init; }
}