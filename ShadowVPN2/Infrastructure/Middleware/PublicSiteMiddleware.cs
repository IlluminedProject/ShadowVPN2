using System.Net;
using System.Text;

namespace ShadowVPN2.Infrastructure.Middleware;

public sealed class PublicSiteMiddleware(
    RequestDelegate next,
    PublicSiteService siteService) {
    public async Task InvokeAsync(HttpContext context) {
        var publicOrigin = new UriBuilder(context.Request.Scheme, context.Request.Host.Host,
            context.Request.Host.Port ?? -1).Uri;
        if (ShouldProxy(context)) {
            var proxy = await siteService.ProxyAsync(publicOrigin, context.Request.Path, context.Request.QueryString,
                context.Request.Method, context.RequestAborted);
            if (proxy is not null) {
                var content = proxy.Content;
                if (proxy.StatusCode == StatusCodes.Status404NotFound &&
                    proxy.ContentType?.StartsWith("text/html", StringComparison.OrdinalIgnoreCase) == true)
                    content = Encoding.UTF8.GetBytes(CreateNotFoundPage(context.Request.Path));
                context.Response.StatusCode = proxy.StatusCode;
                if (proxy.ContentType is not null) context.Response.ContentType = proxy.ContentType;
                context.Response.ContentLength = content.Length;
                if (context.Request.Method == "GET")
                    await context.Response.Body.WriteAsync(content, context.RequestAborted);
                return;
            }
        }

        if (context.Request.PathBase.HasValue || context.Request.Path != "/" ||
            context.Request.Method is not ("GET" or "HEAD")) {
            await next(context);
            return;
        }

        var (_, html) = await siteService.GetAsync(publicOrigin, context.RequestAborted);
        if (html is null) {
            await next(context);
            return;
        }

        context.Response.ContentType = "text/html; charset=utf-8";
        context.Response.ContentLength = Encoding.UTF8.GetByteCount(html);
        if (context.Request.Method == "GET") await context.Response.WriteAsync(html, context.RequestAborted);
    }

    private static bool ShouldProxy(HttpContext context) {
        if (context.Request.PathBase.HasValue || context.Request.Method is not ("GET" or "HEAD")) return false;
        var path = context.Request.Path;
        return path != "/" && !IsApplicationPath(path) &&
               !path.Equals("/favicon.ico", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsApplicationPath(PathString path) {
        return path.StartsWithSegments("/s") || path.StartsWithSegments("/api") ||
               path.StartsWithSegments("/_") || path.StartsWithSegments("/panel") ||
               path.StartsWithSegments("/Account") || path.StartsWithSegments("/admin") ||
               path.StartsWithSegments("/devices") || path.StartsWithSegments("/nodes") ||
               path.StartsWithSegments("/ShadowVPN2") || path.StartsWithSegments("/_content") ||
               path.StartsWithSegments("/static") || path.StartsWithSegments("/css") ||
               path.StartsWithSegments("/js") || path.StartsWithSegments("/images") ||
               path.StartsWithSegments("/lib");
    }

    private static string CreateNotFoundPage(PathString path) {
        var escapedPath = WebUtility.HtmlEncode(path.Value ?? "/");
        var html = """
                   <!doctype html>
                   <html lang="en">
                   <head>
                   <meta charset="utf-8">
                   <meta name="viewport" content="width=device-width, initial-scale=1">
                   <meta name="color-scheme" content="light dark">
                   <title>Page not found</title>
                   <style>
                   :root { font-family: system-ui, sans-serif; color-scheme: light dark; }
                   * { box-sizing: border-box; }
                   body { min-height: 100vh; margin: 0; display: grid; place-items: center; padding: 24px; background: Canvas; color: CanvasText; }
                   main { width: min(100%, 560px); padding: 40px; border: 1px solid color-mix(in srgb, CanvasText 16%, transparent); border-radius: 12px; }
                   .code { color: #6b8afd; font-size: 14px; font-weight: 700; }
                   h1 { margin: 12px 0; font-size: clamp(30px, 7vw, 42px); line-height: 1.1; }
                   p { color: color-mix(in srgb, CanvasText 72%, transparent); line-height: 1.6; }
                   code { overflow-wrap: anywhere; }
                   a { display: inline-flex; margin-top: 12px; padding: 10px 16px; border-radius: 6px; background: #315efb; color: white; text-decoration: none; }
                   </style>
                   </head>
                   <body>
                   <main>
                   <div class="code">404</div>
                   <h1>Page not found</h1>
                   <p>The page at <code>{PATH}</code> is not available.</p>
                   <a href="/">Return to home</a>
                   </main>
                   </body>
                   </html>
                   """;
        return html.Replace("{PATH}", escapedPath, StringComparison.Ordinal);
    }
}