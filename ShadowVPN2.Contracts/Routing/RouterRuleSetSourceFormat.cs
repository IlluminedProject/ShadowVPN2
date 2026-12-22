namespace ShadowVPN2.Contracts.Routing;

public enum RouterRuleSetSourceFormat {
    Auto,
    SingBoxSrs,
    SingBoxJson,
    GitHubSrsCatalog,
    V2RayGeoSiteDat,
    V2RayGeoIpDat,
    PlainTextList,
    AdGuardFilter
}