namespace ShadowVPN2.Entities;

public sealed class PublicSiteSettings {
    public bool Enabled { get; set; }
    public string? SourceUrl { get; set; }
    public string PanelPath { get; set; } = "/panel";
}