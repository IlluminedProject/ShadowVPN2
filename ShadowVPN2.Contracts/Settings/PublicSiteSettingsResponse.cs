namespace ShadowVPN2.Contracts.Settings;

public sealed class PublicSiteSettingsResponse {
    public bool Enabled { get; set; }
    public string? SourceUrl { get; set; }
    public string PanelPath { get; set; } = "/panel";
}