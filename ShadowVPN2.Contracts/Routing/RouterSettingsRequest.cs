namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterSettingsRequest {
    public RouterSettingsDto Router { get; set; } = new();
}