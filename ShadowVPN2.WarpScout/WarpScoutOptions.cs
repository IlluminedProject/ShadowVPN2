namespace ShadowVPN2.WarpScout;

public sealed class WarpScoutOptions {
    public string BinaryPath { get; set; } = "warpscout";
    public int MaxTunnelJobs { get; set; } = 8;
    public TimeSpan JobTimeout { get; set; } = TimeSpan.FromMinutes(5);
    public TimeSpan MaxJobTimeout { get; set; } = TimeSpan.FromMinutes(30);
}