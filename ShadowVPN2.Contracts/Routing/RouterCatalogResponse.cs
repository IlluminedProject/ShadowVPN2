namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterCatalogResponse {
    public IReadOnlyList<RouterCatalogEntry> GeoIp { get; init; } = [];
    public IReadOnlyList<RouterCatalogEntry> GeoSite { get; init; } = [];
}