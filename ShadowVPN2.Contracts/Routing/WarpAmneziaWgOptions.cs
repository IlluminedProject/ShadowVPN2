using ShadowVPN2.Contracts.Protocols;

namespace ShadowVPN2.Contracts.Routing;

public sealed class WarpAmneziaWgOptions : IAwgSettings {
    public string? HeaderProtectionKey { get; set; }
    public bool? RandomTrailers { get; set; }
    public bool? DisableCookies { get; set; }

    public uint? Jc { get; set; }
    public uint? Jmin { get; set; }
    public uint? Jmax { get; set; }
    public int? S1 { get; set; }
    public int? S2 { get; set; }
    public int? S3 { get; set; }
    public int? S4 { get; set; }
    public string? H1 { get; set; }
    public string? H2 { get; set; }
    public string? H3 { get; set; }
    public string? H4 { get; set; }
    public string? I1 { get; set; }
    public string? I2 { get; set; }
    public string? I3 { get; set; }
    public string? I4 { get; set; }
    public string? I5 { get; set; }
}