using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using ShadowVPN2.Contracts.Infrastructure.Extensions;
using ShadowVPN2.Data;
using ShadowVPN2.Entities;

namespace ShadowVPN2.Infrastructure;

public sealed class PublicSiteService(
    GlobalConfigurationService configurationService,
    IHttpClientFactory httpClientFactory) {
    private readonly SemaphoreSlim gate = new(1, 1);
    private CachedSite? cached;

    public async Task<(PublicSiteSettings Settings, string? Html)> GetAsync(Uri publicOrigin,
        CancellationToken cancellationToken = default) {
        var settings = await configurationService.GetAsync(cancellationToken)
            .Then(configuration => configuration.PublicSite);
        if (!settings.Enabled || string.IsNullOrWhiteSpace(settings.SourceUrl)) return (settings, null);
        if (cached is { } value && value.Url == settings.SourceUrl && value.PublicOrigin == publicOrigin &&
            value.ExpiresAt > DateTimeOffset.UtcNow)
            return (settings, value.Html);
        return (settings, await FetchAsync(settings.SourceUrl, publicOrigin, cancellationToken));
    }

    public async Task SaveAsync(PublicSiteSettings settings, CancellationToken cancellationToken = default) {
        Validate(settings);
        string? html = null;
        if (settings.Enabled) {
            var source = new Uri(settings.SourceUrl!, UriKind.Absolute);
            html = await FetchAsync(settings.SourceUrl!, source, cancellationToken);
        }

        await configurationService.UpdateAsync(configuration => {
            configuration.PublicSite = settings;
            configuration.PanelPath = settings.PanelPath;
            return Task.CompletedTask;
        }, cancellationToken);
        cached = html is null
            ? null
            : new CachedSite(settings.SourceUrl!,
                new Uri(settings.SourceUrl!, UriKind.Absolute), html, DateTimeOffset.UtcNow.AddMinutes(1));
    }

    public async Task<ProxyResponse?> ProxyAsync(Uri publicOrigin, PathString path, QueryString query,
        string method, CancellationToken cancellationToken = default) {
        var settings = await configurationService.GetAsync(cancellationToken)
            .Then(configuration => configuration.PublicSite);
        if (!settings.Enabled || string.IsNullOrWhiteSpace(settings.SourceUrl) || method is not ("GET" or "HEAD"))
            return null;

        var source = new Uri(settings.SourceUrl!, UriKind.Absolute);
        var target = new UriBuilder(source.Scheme, source.Host, source.Port) {
            Path = MapUpstreamPath(source, path.Value ?? "/"),
            Query = query.HasValue ? query.Value![1..] : string.Empty
        }.Uri;
        using var response = await httpClientFactory.CreateClient().GetAsync(target, cancellationToken);
        var contentType = response.Content.Headers.ContentType?.ToString();
        var content = method == "HEAD" ? [] : await response.Content.ReadAsByteArrayAsync(cancellationToken);
        if (contentType?.StartsWith("text/html", StringComparison.OrdinalIgnoreCase) == true) {
            content = Encoding.UTF8.GetBytes(
                RewriteDomainLinks(Encoding.UTF8.GetString(content), source, publicOrigin,
                    GetPublicDirectoryPath(path.Value ?? "/")));
        }

        return new ProxyResponse((int)response.StatusCode, contentType, content);
    }

    private static string MapUpstreamPath(Uri source, string requestedPath) {
        var sourcePath = NormalizeBasePath(source.AbsolutePath);
        var sourceRoot = sourcePath.TrimEnd('/');
        if (sourcePath == "/" || requestedPath.Equals(sourceRoot, StringComparison.OrdinalIgnoreCase) ||
            requestedPath.StartsWith(sourcePath, StringComparison.OrdinalIgnoreCase))
            return requestedPath;
        return sourceRoot + (requestedPath.StartsWith('/') ? requestedPath : "/" + requestedPath);
    }

    private static string GetPublicDirectoryPath(string path) {
        if (path.EndsWith("/", StringComparison.Ordinal)) return path;
        var separator = path.LastIndexOf('/');
        return separator < 0 ? "/" : path[..(separator + 1)];
    }

    private static string NormalizeBasePath(string path) {
        if (string.IsNullOrEmpty(path) || path == "/") return "/";
        return "/" + path.Trim('/').TrimEnd('/') + "/";
    }

    private async Task<string> FetchAsync(string url, Uri publicOrigin, CancellationToken cancellationToken) {
        await gate.WaitAsync(cancellationToken);
        try {
            if (cached is { } value && value.Url == url && value.PublicOrigin == publicOrigin &&
                value.ExpiresAt > DateTimeOffset.UtcNow)
                return value.Html;
            using var response = await httpClientFactory.CreateClient().GetAsync(url, cancellationToken);
            if (!response.IsSuccessStatusCode)
                throw new InvalidOperationException($"Public site returned HTTP {(int)response.StatusCode}");
            if (response.Content.Headers.ContentType?.MediaType is not "text/html")
                throw new InvalidOperationException("Public site must return HTML content");
            var html = await response.Content.ReadAsStringAsync(cancellationToken);
            if (html.Length > 2_000_000)
                throw new InvalidOperationException("Public site is too large");
            var source = new Uri(url, UriKind.Absolute);
            html = RewriteDomainLinks(html, source, publicOrigin, NormalizeBasePath(source.AbsolutePath));
            cached = new CachedSite(url, publicOrigin, html, DateTimeOffset.UtcNow.AddMinutes(1));
            return html;
        }
        finally { gate.Release(); }
    }

    private static string RewriteDomainLinks(string html, Uri source, Uri publicOrigin, string publicBasePath) {
        var sourceHost = source.Host;
        var publicAuthority = publicOrigin.GetLeftPart(UriPartial.Authority);
        html = Regex.Replace(html,
            "(?<prefix>\\b(?:href|src|action)\\s*=\\s*[\\\"'])(?<url>(?:https?:)?//[^\\\"'\\s>]+)(?<suffix>[\\\"'])",
            match => {
                var value = match.Groups["url"].Value;
                var candidate = value.StartsWith("//", StringComparison.Ordinal)
                    ? new Uri($"{source.Scheme}:{value}", UriKind.Absolute)
                    : new Uri(value, UriKind.Absolute);
                return candidate.Host.Equals(sourceHost, StringComparison.OrdinalIgnoreCase)
                    ? $"{match.Groups["prefix"].Value}{publicAuthority}{candidate.PathAndQuery}{candidate.Fragment}{match.Groups["suffix"].Value}"
                    : match.Value;
            }, RegexOptions.IgnoreCase);
        return SetBaseUrl(html, publicOrigin, publicBasePath);
    }

    private static string SetBaseUrl(string html, Uri publicOrigin, string publicBasePath) {
        var baseTag =
            $"<base href=\"{WebUtility.HtmlEncode(publicOrigin.GetLeftPart(UriPartial.Authority) + NormalizeBasePath(publicBasePath))}\">";
        html = Regex.Replace(html, "<base\\b[^>]*>", baseTag, RegexOptions.IgnoreCase);
        var head = html.IndexOf("<head", StringComparison.OrdinalIgnoreCase);
        if (head < 0 || html.Contains(baseTag, StringComparison.Ordinal)) return html;
        var end = html.IndexOf('>', head);
        return end < 0 ? html : html.Insert(end + 1, baseTag);
    }

    private static void Validate(PublicSiteSettings settings) {
        if (!settings.Enabled) {
            ValidatePanelPath(settings.PanelPath);
            return;
        }

        if (!Uri.TryCreate(settings.SourceUrl, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") || !string.IsNullOrEmpty(uri.UserInfo))
            throw new ArgumentException("Source URL must be an absolute HTTP or HTTPS URL", nameof(settings));
        if (settings.SourceUrl.Length > 2048) throw new ArgumentException("Source URL is too long", nameof(settings));
        ValidatePanelPath(settings.PanelPath);
    }

    private static void ValidatePanelPath(string path) {
        if (!Uri.TryCreate(path, UriKind.Relative, out var panelPath) ||
            !path.StartsWith('/') || path.Contains("//") || path.Contains("..", StringComparison.Ordinal) ||
            panelPath.OriginalString.Length is < 2 or > 128)
            throw new ArgumentException("Panel path is invalid", nameof(path));
    }

    public sealed record ProxyResponse(int StatusCode, string? ContentType, byte[] Content);

    private sealed record CachedSite(string Url, Uri PublicOrigin, string Html, DateTimeOffset ExpiresAt);
}