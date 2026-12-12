using System.Net;
using System.Text.Json;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuleSetSynchronizer(
    IHttpClientFactory httpClientFactory,
    ILogger<RouterRuleSetSynchronizer> logger) {
    private const string CatalogFileName = "catalog.json";
    private static readonly TimeSpan RefreshInterval = TimeSpan.FromHours(24);
    private readonly SemaphoreSlim catalogLock = new(1, 1);
    private RouterCatalogResponse? catalog;
    private DateTimeOffset catalogLoadedAt;

    public async Task<RouterCatalogResponse> GetCatalogAsync(string directory,
        bool forceRefresh = false, CancellationToken cancellationToken = default) {
        Directory.CreateDirectory(directory);
        await catalogLock.WaitAsync(cancellationToken);
        try {
            if (!forceRefresh && catalog is not null && DateTimeOffset.UtcNow - catalogLoadedAt < RefreshInterval)
                return catalog;

            var diskPath = Path.Combine(directory, CatalogFileName);
            if (!forceRefresh && catalog is null && File.Exists(diskPath) &&
                DateTimeOffset.UtcNow - File.GetLastWriteTimeUtc(diskPath) < RefreshInterval) {
                var cached = await ReadCatalogAsync(diskPath, cancellationToken);
                if (cached is not null) {
                    catalog = cached;
                    catalogLoadedAt = File.GetLastWriteTimeUtc(diskPath);
                    return cached;
                }
            }

            try {
                var refreshed = await DownloadCatalogAsync(cancellationToken);
                var temporary = diskPath + ".tmp-" + Guid.NewGuid().ToString("N");
                try {
                    await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(refreshed), cancellationToken);
                    var verified = await ReadCatalogAsync(temporary, cancellationToken)
                                   ?? throw new InvalidDataException("Downloaded router catalog is invalid");
                    File.Move(temporary, diskPath, true);
                    catalog = verified;
                    catalogLoadedAt = DateTimeOffset.UtcNow;
                    return verified;
                }
                finally {
                    if (File.Exists(temporary)) File.Delete(temporary);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                throw;
            }
            catch (Exception exception) {
                var fallback = catalog ?? await ReadCatalogAsync(diskPath, cancellationToken);
                if (fallback is null) throw;
                logger.LogWarning(exception, "Failed to refresh router catalog; keeping previous copy");
                catalog = fallback;
                catalogLoadedAt = File.Exists(diskPath) ? File.GetLastWriteTimeUtc(diskPath) : DateTimeOffset.UtcNow;
                return fallback;
            }
        }
        finally {
            catalogLock.Release();
        }
    }

    public async Task<RouterRuleSetRefreshResponse> SynchronizeAsync(IEnumerable<RouterRuleSet> ruleSets,
        string directory, IEnumerable<Guid>? requiredRuleSetIds = null, bool forceRefresh = false,
        CancellationToken cancellationToken = default) {
        Directory.CreateDirectory(directory);
        var required = requiredRuleSetIds?.ToHashSet() ?? [];
        var refreshed = 0;
        var failed = 0;
        foreach (var ruleSet in ruleSets) {
            cancellationToken.ThrowIfCancellationRequested();
            try {
                if (await SynchronizeAsync(ruleSet, directory, forceRefresh, cancellationToken)) refreshed++;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                throw;
            }
            catch (Exception exception) when (!required.Contains(ruleSet.Id)) {
                failed++;
                logger.LogWarning(exception, "Failed to refresh unused router rule set {RuleSetName}", ruleSet.Name);
            }
        }

        return new RouterRuleSetRefreshResponse { Refreshed = refreshed, Failed = failed };
    }

    private async Task<bool> SynchronizeAsync(RouterRuleSet ruleSet, string directory, bool forceRefresh,
        CancellationToken cancellationToken) {
        var destination = GetPath(directory, ruleSet);
        var existingIsValid = await RouterRuleSetFileValidator.IsValidAsync(destination, ruleSet.Format,
            cancellationToken);
        if (!forceRefresh && existingIsValid &&
            DateTimeOffset.UtcNow - File.GetLastWriteTimeUtc(destination) < RefreshInterval)
            return false;

        if (!existingIsValid && File.Exists(destination))
            File.Delete(destination);

        var source = GetUri(ruleSet);
        var temporary = destination + ".tmp-" + Guid.NewGuid().ToString("N");
        try {
            using var client = httpClientFactory.CreateClient(nameof(RouterRuleSetSynchronizer));
            using var response = await SendWithRedirectsAsync(client, source, cancellationToken);
            response.EnsureSuccessStatusCode();
            await using (var input = await response.Content.ReadAsStreamAsync(cancellationToken))
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                             81920, true)) {
                await input.CopyToAsync(output, cancellationToken);
                await output.FlushAsync(cancellationToken);
            }

            if (!await RouterRuleSetFileValidator.IsValidAsync(temporary, ruleSet.Format, cancellationToken))
                throw new InvalidDataException($"Downloaded router rule set is invalid: {ruleSet.Name}");

            File.Move(temporary, destination, true);
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
            throw;
        }
        catch (Exception exception) when (existingIsValid) {
            logger.LogWarning(exception, "Failed to refresh router rule set {RuleSetName}; keeping previous copy",
                ruleSet.Name);
            return false;
        }
        catch (Exception exception) {
            logger.LogError(exception, "Failed to refresh router rule set {RuleSetName}", ruleSet.Name);
            throw;
        }
        finally {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private async Task<RouterCatalogResponse> DownloadCatalogAsync(CancellationToken cancellationToken) {
        using var client = httpClientFactory.CreateClient(nameof(RouterRuleSetSynchronizer));
        using var root = await DownloadTreeAsync(client,
            new Uri("https://api.github.com/repos/MetaCubeX/meta-rules-dat/git/trees/sing"), cancellationToken);
        var geoTree = root.RootElement.GetProperty("tree").EnumerateArray()
            .Single(entry => entry.GetProperty("path").GetString() == "geo");
        var geoTreeSha = geoTree.GetProperty("sha").GetString()
                         ?? throw new InvalidDataException("GitHub tree response has no geo tree SHA");
        using var geo = await DownloadTreeAsync(client,
            new Uri($"https://api.github.com/repos/MetaCubeX/meta-rules-dat/git/trees/{geoTreeSha}"),
            cancellationToken);
        var geoIpSha = FindTreeSha(geo, "geoip");
        var geoSiteSha = FindTreeSha(geo, "geosite");
        using var geoIp = await DownloadTreeAsync(client,
            new Uri($"https://api.github.com/repos/MetaCubeX/meta-rules-dat/git/trees/{geoIpSha}?recursive=1"),
            cancellationToken);
        using var geoSite = await DownloadTreeAsync(client,
            new Uri($"https://api.github.com/repos/MetaCubeX/meta-rules-dat/git/trees/{geoSiteSha}?recursive=1"),
            cancellationToken);
        return new RouterCatalogResponse {
            GeoIp = ParseCatalogEntries(geoIp, RouterRuleSetSource.GeoIpCatalog, string.Empty),
            GeoSite = ParseCatalogEntries(geoSite, RouterRuleSetSource.GeoSiteCatalog, string.Empty)
        };
    }

    private static string FindTreeSha(JsonDocument tree, string directoryName) {
        return tree.RootElement.GetProperty("tree").EnumerateArray()
                   .Single(entry => entry.GetProperty("path").GetString() == directoryName)
                   .GetProperty("sha").GetString()
               ?? throw new InvalidDataException($"GitHub tree response has no SHA for {directoryName}");
    }

    private static async Task<JsonDocument> DownloadTreeAsync(HttpClient client, Uri uri,
        CancellationToken cancellationToken) {
        using var response = await SendWithRedirectsAsync(client, uri, cancellationToken,
            request => request.Headers.UserAgent.ParseAdd("ShadowVPN2"));
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        return await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
    }

    internal static async Task<HttpResponseMessage> SendWithRedirectsAsync(HttpClient client, Uri uri,
        CancellationToken cancellationToken, Action<HttpRequestMessage>? configureRequest = null) {
        if (uri.Scheme != Uri.UriSchemeHttps)
            throw new HttpRequestException("Rule-set downloads require HTTPS");

        for (var redirects = 0;; redirects++) {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            configureRequest?.Invoke(request);
            var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
                cancellationToken);
            if (!IsRedirect(response.StatusCode)) return response;

            var location = response.Headers.Location;
            if (location is null || redirects == 3) {
                response.Dispose();
                throw new HttpRequestException("Rule-set download exceeded the HTTPS redirect limit");
            }

            var next = location.IsAbsoluteUri ? location : new Uri(uri, location);
            response.Dispose();
            if (next.Scheme != Uri.UriSchemeHttps)
                throw new HttpRequestException("Rule-set redirects must remain on HTTPS");
            uri = next;
        }
    }

    private static bool IsRedirect(HttpStatusCode statusCode) {
        return statusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Redirect or
            HttpStatusCode.RedirectMethod or HttpStatusCode.TemporaryRedirect or
            HttpStatusCode.PermanentRedirect;
    }

    internal static IReadOnlyList<RouterCatalogEntry> ParseCatalogEntries(JsonDocument tree,
        RouterRuleSetSource source, string prefix) {
        if (!tree.RootElement.TryGetProperty("tree", out var entries) || entries.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("GitHub tree response does not contain a tree");
        return entries.EnumerateArray()
            .Where(entry => entry.TryGetProperty("type", out var type) && type.GetString() == "blob" &&
                            entry.TryGetProperty("path", out var path) && path.GetString() is { } value &&
                            value.StartsWith(prefix, StringComparison.Ordinal) &&
                            value.EndsWith(".srs", StringComparison.Ordinal) &&
                            !value[prefix.Length..^4].Contains('/'))
            .Select(entry => entry.GetProperty("path").GetString()![prefix.Length..^4])
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .Select(name => new RouterCatalogEntry { Name = name, Source = source })
            .ToList();
    }

    private static async Task<RouterCatalogResponse?> ReadCatalogAsync(string path,
        CancellationToken cancellationToken) {
        if (!File.Exists(path)) return null;
        try {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                4096, true);
            var value = await JsonSerializer.DeserializeAsync<RouterCatalogResponse>(stream,
                cancellationToken: cancellationToken);
            return value is not null && value.GeoIp.Count > 0 && value.GeoSite.Count > 0 ? value : null;
        }
        catch (JsonException) {
            return null;
        }
        catch (IOException) {
            return null;
        }
    }

    internal static string GetPath(string directory, RouterRuleSet ruleSet) {
        return Path.Combine(directory, ruleSet.Id.ToString("N") +
                                       (ruleSet.Format == RouterRuleSetFormat.Binary ? ".srs" : ".json"));
    }

    internal static Uri GetUri(RouterRuleSet ruleSet) {
        if (ruleSet.Source == RouterRuleSetSource.CustomUrl) {
            if (!Uri.TryCreate(ruleSet.Url, UriKind.Absolute, out var custom) || custom.Scheme != Uri.UriSchemeHttps ||
                !(custom.AbsolutePath.EndsWith(".srs", StringComparison.OrdinalIgnoreCase) ||
                  custom.AbsolutePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) ||
                (ruleSet.Format == RouterRuleSetFormat.Binary &&
                 !custom.AbsolutePath.EndsWith(".srs", StringComparison.OrdinalIgnoreCase)) ||
                (ruleSet.Format == RouterRuleSetFormat.Source &&
                 !custom.AbsolutePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))) {
                throw new InvalidOperationException(
                    "Custom router rule-set URL extension must match its selected format");
            }

            return custom;
        }

        var category = ruleSet.Source == RouterRuleSetSource.GeoIpCatalog ? "geoip" : "geosite";
        var name = Uri.EscapeDataString(ruleSet.CatalogName ??
                                        throw new InvalidOperationException("Catalog name is required"));
        return new Uri($"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/{category}/{name}.srs");
    }
}