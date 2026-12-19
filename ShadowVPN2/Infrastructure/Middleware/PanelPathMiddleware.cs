using ShadowVPN2.Data;

namespace ShadowVPN2.Infrastructure.Middleware;

public sealed class PanelPathMiddleware(
    RequestDelegate next,
    GlobalConfigurationService configurationService) {
    public async Task InvokeAsync(HttpContext context) {
        var configuration = await configurationService.GetAsync(context.RequestAborted);
        var panelPath = Normalize(configuration.PanelPath);
        var path = context.Request.Path;
        if (path.StartsWithSegments("/api/router/warp/internal")
            || path.StartsWithSegments("/_content")
            || path.StartsWithSegments("/_framework")
            || path.Equals("/_blazor")) {
            await next(context);
            return;
        }

        if (!configuration.PublicSite.Enabled) {
            if (path == "/")
                context.Response.Redirect($"/devices{context.Request.QueryString}", true);
            else
                await next(context);
            return;
        }

        if (path.Equals(panelPath, StringComparison.OrdinalIgnoreCase)) {
            context.Response.Redirect($"{panelPath}/devices{context.Request.QueryString}", true);
            return;
        }

        if (path.StartsWithSegments(panelPath, out var panelPathValue)) {
            if (!panelPathValue.HasValue || panelPathValue == "/") {
                context.Response.Redirect($"{panelPath}/devices{context.Request.QueryString}", true);
                return;
            }

            context.Request.PathBase = panelPath;
            context.Request.Path = panelPathValue;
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