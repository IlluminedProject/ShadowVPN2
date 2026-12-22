namespace ShadowVPN2.Contracts.Routing;

public static class RouterRuleSetSourceDefaults {
    public static List<RouterRuleSetSource> Create() {
        return [
            new() {
                Id = new Guid(1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                Name = "MetaCubeX GeoSite",
                Url = "https://github.com/MetaCubeX/meta-rules-dat/tree/sing/geo/geosite",
                Format = RouterRuleSetSourceFormat.GitHubSrsCatalog,
                TagPrefix = "geosite"
            },
            new() {
                Id = new Guid(2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                Name = "MetaCubeX GeoIP",
                Url = "https://github.com/MetaCubeX/meta-rules-dat/tree/sing/geo/geoip",
                Format = RouterRuleSetSourceFormat.GitHubSrsCatalog,
                TagPrefix = "geoip"
            }
        ];
    }
}