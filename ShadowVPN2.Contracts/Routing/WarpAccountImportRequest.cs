namespace ShadowVPN2.Contracts.Routing;

public sealed record WarpAccountImportRequest(string Name, string AccountJson) {
    public const int MaxBytes = 65536;
}