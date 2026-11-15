using ShadowVPN2.Data;

namespace ShadowVPN2.Infrastructure.Middleware;

public sealed class PanelPathMiddleware(
    RequestDelegate next,
    GlobalConfigurationService configurationService) {
    public async Task InvokeAsync(HttpContext context) {
        var configuration = await configurationService.GetAsync(context.RequestAborted);
        if (!configuration.PublicSite.Enabled) {
            await next(context);
            return;
        }

        var panelPath = Normalize(configuration.PanelPath);
        var path = context.Request.Path;

        if (path.StartsWithSegments(panelPath, out var panelPathValue)) {
            context.Request.PathBase = panelPath;
            context.Request.Path = panelPathValue.HasValue && panelPathValue != "/"
                ? panelPathValue
                : "/devices";
            await next(context);
            return;
        }

        if (path.StartsWithSegments("/api") || path.StartsWithSegments("/_") ||
            path.StartsWithSegments("/static") || path.StartsWithSegments("/css") ||
            path.StartsWithSegments("/js") || path.StartsWithSegments("/images") ||
            path.StartsWithSegments("/lib") || path.StartsWithSegments("/favicon.ico")) {
            await next(context);
            return;
        }

        if (IsPanelPath(path)) {
            context.Response.Redirect(string.Concat(panelPath, path.Value, context.Request.QueryString),
                true);
            return;
        }

        await next(context);
    }

    private static bool IsPanelPath(PathString path) {
        return path.StartsWithSegments("/Account") || path.StartsWithSegments("/admin") ||
               path.StartsWithSegments("/devices") || path.StartsWithSegments("/nodes");
    }

    private static PathString Normalize(string? value) {
        if (string.IsNullOrWhiteSpace(value)) return "/panel";
        var path = value.Trim();
        if (!path.StartsWith('/')) path = "/" + path;
        return path.TrimEnd('/');
    }
}