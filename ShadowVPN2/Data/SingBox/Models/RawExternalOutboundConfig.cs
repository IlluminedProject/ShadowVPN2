namespace ShadowVPN2.Data.SingBox.Models;

public sealed class RawExternalOutboundConfig : OutboundConfig {
    public required string RawJson { get; init; }
}