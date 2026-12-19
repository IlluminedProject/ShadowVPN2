namespace ShadowVPN2.Infrastructure.Middleware;

internal static class ApplicationAssetPaths {
    public static bool IsSharedPath(PathString path) {
        return path.StartsWithSegments("/_content")
               || path.StartsWithSegments("/_framework")
               || path.StartsWithSegments("/_blazor")
               || path.StartsWithSegments("/favicon.ico")
               || path.Value?.EndsWith(".styles.css", StringComparison.OrdinalIgnoreCase) == true;
    }
}