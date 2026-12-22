namespace ShadowVPN2.Contracts.Routing;

public static class RouterRuleSetSourceFormats {
    public static bool IsCollection(RouterRuleSetSource source) {
        return source.Kind == RouterRuleSetSourceKind.Url &&
               (source.Format is RouterRuleSetSourceFormat
                        .GitHubSrsCatalog
                    or RouterRuleSetSourceFormat.V2RayGeoSiteDat or
                    RouterRuleSetSourceFormat.V2RayGeoIpDat ||
                (source.Format == RouterRuleSetSourceFormat.Auto &&
                 Uri.TryCreate(source.Url, UriKind.Absolute,
                     out var uri) &&
                 (IsGitHubCatalog(uri) ||
                  DetectGeoDatFormat(uri) != null)));
    }

    public static bool IsGitHubCatalog(Uri uri) {
        if (!uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase)) return false;
        var parts = uri.AbsolutePath.Trim('/').Split('/');
        return parts.Length >= 2 && parts[0].Length != 0 && parts[1].Length != 0 &&
               (parts.Length == 2 || (parts.Length >= 4 && parts[2] == "tree" && parts[3].Length != 0));
    }

    public static RouterRuleSetSourceFormat? DetectGeoDatFormat(Uri uri) {
        var fileName = uri.AbsolutePath.AsSpan();
        fileName = fileName[(fileName.LastIndexOf('/') + 1)..];
        if (!fileName.EndsWith(".dat", StringComparison.OrdinalIgnoreCase)) return null;
        if (fileName.Contains("geosite", StringComparison.OrdinalIgnoreCase))
            return RouterRuleSetSourceFormat.V2RayGeoSiteDat;
        if (fileName.Contains("geoip", StringComparison.OrdinalIgnoreCase))
            return RouterRuleSetSourceFormat.V2RayGeoIpDat;
        return null;
    }
}