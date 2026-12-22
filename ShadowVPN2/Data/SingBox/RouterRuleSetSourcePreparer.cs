using System.ComponentModel;
using System.Text.Json;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuleSetSourcePreparer(IHttpClientFactory clients, IRouterRuleSetCli cli) {
    internal async Task<JsonElement?> ReadTagAsync(RouterRuleSetSource source, string tag, CancellationToken token) {
        var directory = Directory.CreateTempSubdirectory("router-tag-");
        try {
            var prepared = await PrepareAsync(source, directory.FullName, token);
            var indexed =
                prepared.Tags.FirstOrDefault(item => item.Tag.Equals(tag, StringComparison.OrdinalIgnoreCase));
            if (indexed is null) return null;
            var payload = await prepared.CompileAsync(indexed.Tag, token);
            var path = payload.Path;
            if (payload.Format == RouterRuleSetFormat.Binary) {
                path = Path.Combine(directory.FullName, "preview.json");
                await cli.DecompileAsync(payload.Path, path, token);
            }

            await using var stream = File.OpenRead(path);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: token);
            return document.RootElement.Clone();
        }
        finally {
            directory.Delete(true);
        }
    }

    public async Task<RouterPreparedRuleSetSource> PrepareAsync(RouterRuleSetSource source, string workingDirectory,
        CancellationToken cancellationToken) {
        var singleTag = source.TagName?.Trim();
        if (source.Kind == RouterRuleSetSourceKind.Inline)
            return Text(RequireTag(singleTag), source.InlineContent);

        if (!Uri.TryCreate(source.Url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            throw new InvalidDataException("Rule-set source requires an HTTPS URL");
        var format = source.Format;
        if (format == RouterRuleSetSourceFormat.GitHubSrsCatalog ||
            (format == RouterRuleSetSourceFormat.Auto && RouterRuleSetSourceFormats.IsGitHubCatalog(uri)))
            return await PrepareCatalogAsync(source, uri, workingDirectory, cancellationToken);

        var input = Path.Combine(workingDirectory, "download");
        await DownloadAsync(uri, input, cancellationToken);
        if (format == RouterRuleSetSourceFormat.Auto)
            format = await DetectFormatAsync(uri, input, cancellationToken);
        if (format is RouterRuleSetSourceFormat.V2RayGeoSiteDat or RouterRuleSetSourceFormat.V2RayGeoIpDat) {
            var geoSite = format == RouterRuleSetSourceFormat.V2RayGeoSiteDat;
            var data = RouterV2RayRuleSetReader.Read(await File.ReadAllBytesAsync(input, cancellationToken), geoSite);
            var categories = data.ToDictionary(pair => WithPrefix(source, pair.Key), pair => pair.Value,
                StringComparer.OrdinalIgnoreCase);
            return new RouterPreparedRuleSetSource(categories.Select(pair => new RouterRuleSetTag {
                Tag = pair.Key, SupportsAttributes = geoSite,
                Attributes = pair.Value.Entries.SelectMany(entry => entry.Attributes)
                    .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToArray()
            }).ToArray(), async (tag, token) => {
                var at = tag.IndexOf('@');
                var category = categories[at < 0 ? tag : tag[..at]];
                if (!geoSite && category.Entries.Count == 0)
                    throw new InvalidDataException("GeoIP category contains no CIDRs");
                var entries = category.Entries.AsEnumerable();
                if (at >= 0) {
                    var attribute = tag[(at + 1)..];
                    var invertAttribute = attribute.StartsWith('!');
                    if (invertAttribute) attribute = attribute[1..];
                    entries = entries.Where(entry =>
                        entry.Attributes.Contains(attribute, StringComparer.OrdinalIgnoreCase) != invertAttribute);
                }

                var path = Path.Combine(workingDirectory, $"{Guid.NewGuid():N}.json");
                await RouterRuleSetSourceJson.WriteAsync(path, entries, category.Invert, token);
                return await CompileAsync(tag, path, false, token);
            });
        }

        singleTag = RequireTag(singleTag);
        switch (format) {
            case RouterRuleSetSourceFormat.SingBoxSrs:
                await ValidateAsync(input, RouterRuleSetFormat.Binary, cancellationToken);
                return Single(singleTag,
                    (tag, _) => Task.FromResult(new RouterRuntimeRuleSet(tag, RouterRuleSetFormat.Binary, input)));
            case RouterRuleSetSourceFormat.SingBoxJson:
                await ValidateAsync(input, RouterRuleSetFormat.Source, cancellationToken);
                return Single(singleTag, (tag, token) => CompileAsync(tag, input, false, token));
            case RouterRuleSetSourceFormat.PlainTextList:
                return Text(singleTag, await File.ReadAllTextAsync(input, cancellationToken));
            case RouterRuleSetSourceFormat.AdGuardFilter:
                return Single(singleTag, (tag, token) => CompileAsync(tag, input, true, token));
            default:
                throw new InvalidDataException("Unknown rule-set source format");
        }

        RouterPreparedRuleSetSource Text(string tag, string? content) {
            var targets = RouterPlainTextRuleSetParser.Parse(content);
            ValidateTargets(targets);
            if (!targets.HasTargets) throw new InvalidDataException("Text source contains no conditions");
            return Single(tag, async (name, token) => {
                var path = Path.Combine(workingDirectory, $"{Guid.NewGuid():N}.json");
                await RouterRuleSetSourceJson.WriteAsync(path, targets, token);
                return await CompileAsync(name, path, false, token);
            });
        }

        async Task<RouterRuntimeRuleSet> CompileAsync(string tag, string path, bool adGuard, CancellationToken token) {
            var output = Path.Combine(workingDirectory, $"{Guid.NewGuid():N}.srs");
            if (adGuard) await cli.ConvertAdGuardAsync(path, output, token);
            else {
                try { await cli.CompileAsync(path, output, token); }
                catch (Win32Exception exception) when (exception.NativeErrorCode == 2) {
                    return new RouterRuntimeRuleSet(tag, RouterRuleSetFormat.Source, path);
                }
            }

            await ValidateAsync(output, RouterRuleSetFormat.Binary, token);
            return new RouterRuntimeRuleSet(tag, RouterRuleSetFormat.Binary, output);
        }
    }

    private async Task<RouterPreparedRuleSetSource> PrepareCatalogAsync(RouterRuleSetSource source, Uri uri,
        string workingDirectory, CancellationToken cancellationToken) {
        if (!RouterRuleSetSourceFormats.IsGitHubCatalog(uri)) {
            throw new InvalidDataException(
                "Use a GitHub repository or a /tree/<ref>/<folder> URL for a GitHub SRS catalog");
        }

        var parts = uri.AbsolutePath.Trim('/').Split('/');
        var repo = string.Join('/', parts.Take(2));
        var reference = parts.Length == 2 ? "HEAD" : Uri.UnescapeDataString(parts[3]);
        var revision = Uri.EscapeDataString(reference);
        using var client = clients.CreateClient(nameof(RouterRuleSetSynchronizer));
        var folder = string.Empty;
        var treeId = reference;
        foreach (var part in parts.Skip(4).Select(Uri.UnescapeDataString)) {
            using var tree = await ReadTreeAsync(treeId);
            folder += part + '/';
            treeId = Items(tree).EnumerateArray()
                         .Where(item => GetString(item, "type") == "tree" && GetString(item, "path") == part)
                         .Select(item => GetString(item, "sha")).FirstOrDefault() ??
                     throw CatalogError($"GitHub catalog folder '{folder}' was not found");
        }

        var paths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var attributes = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        using var subtree = await ReadTreeAsync(treeId, true);
        foreach (var item in Items(subtree).EnumerateArray()) {
            if (GetString(item, "type") != "blob" || GetString(item, "path") is not { } path ||
                !path.EndsWith(".srs", StringComparison.OrdinalIgnoreCase)) continue;
            var category = Path.GetFileNameWithoutExtension(path);
            var at = category.IndexOf('@');
            if (at >= 0 && (at == 0 || at == category.Length - 1 || category[at + 1] == '!' ||
                            category.AsSpan(at + 1).Contains('@'))) continue;
            var tag = WithPrefix(source, category);
            if (!paths.TryAdd(tag, folder + path))
                throw CatalogError($"GitHub catalog contains duplicate tag '{tag}'");
            if (at < 0) continue;
            var baseTag = WithPrefix(source, category[..at]);
            if (!attributes.TryGetValue(baseTag, out var values)) attributes.Add(baseTag, values = []);
            values.Add(category[(at + 1)..]);
        }

        var tags = paths.Keys.Where(tag => !tag.Contains('@')).Order(StringComparer.OrdinalIgnoreCase).Select(tag => {
            var values = attributes.GetValueOrDefault(tag);
            return new RouterRuleSetTag {
                Tag = tag, SupportsPrebuiltAttributes = values != null,
                Attributes = values == null ? [] : values.Order(StringComparer.OrdinalIgnoreCase).ToArray()
            };
        }).ToArray();
        if (tags.Length == 0) throw CatalogError("GitHub catalog contains no base .srs files");
        return new RouterPreparedRuleSetSource(tags,
            async (tag, token) => {
                var path = string.Join('/', paths[tag].Split('/').Select(Uri.EscapeDataString));
                var raw = new Uri($"https://raw.githubusercontent.com/{repo}/{revision}/{path}");
                var output = Path.Combine(workingDirectory, $"{Guid.NewGuid():N}.srs");
                await DownloadAsync(raw, output, token);
                await ValidateAsync(output, RouterRuleSetFormat.Binary, token);
                return new RouterRuntimeRuleSet(tag, RouterRuleSetFormat.Binary, output);
            });

        async Task<JsonDocument> ReadTreeAsync(string id, bool recursive = false) {
            var query = recursive ? "?recursive=1" : "";
            var endpoint = new Uri($"https://api.github.com/repos/{repo}/git/trees/{Uri.EscapeDataString(id)}{query}");
            try {
                using var response = await SendAsync(client, endpoint, cancellationToken);
                response.EnsureSuccessStatusCode();
                await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
                return await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
            }
            catch (Exception exception) when (exception is HttpRequestException or JsonException or IOException) {
                throw new RouterRuleSetSynchronizationException(
                    $"Could not read GitHub catalog tree '{id}': {exception.Message}", exception);
            }
        }

        static JsonElement Items(JsonDocument tree) {
            var root = tree.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("tree", out var items) || items.ValueKind != JsonValueKind.Array ||
                (root.TryGetProperty("truncated", out var truncated) && truncated.ValueKind == JsonValueKind.True))
                throw CatalogError("GitHub returned an incomplete rule-set tree");
            return items;
        }

        static string? GetString(JsonElement item, string key) {
            return item.ValueKind == JsonValueKind.Object && item.TryGetProperty(key, out var value) &&
                   value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
        }

        static RouterRuleSetSynchronizationException CatalogError(string message) {
            return new RouterRuleSetSynchronizationException(message);
        }
    }

    private async Task DownloadAsync(Uri uri, string path, CancellationToken cancellationToken) {
        using var client = clients.CreateClient(nameof(RouterRuleSetSynchronizer));
        using var response = await SendAsync(client, uri, cancellationToken);
        response.EnsureSuccessStatusCode();
        await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, true);
        await response.Content.CopyToAsync(file, cancellationToken);
    }

    private static Task<HttpResponseMessage>
        SendAsync(HttpClient client, Uri uri, CancellationToken cancellationToken) {
        return RouterRuleSetSynchronizer.SendWithRedirectsAsync(client, uri, cancellationToken,
            request => request.Headers.UserAgent.ParseAdd("ShadowVPN2"));
    }

    private static async Task<RouterRuleSetSourceFormat> DetectFormatAsync(Uri uri, string path,
        CancellationToken token) {
        if (await RouterRuleSetFileValidator.IsValidAsync(path, RouterRuleSetFormat.Binary, token))
            return RouterRuleSetSourceFormat.SingBoxSrs;
        var fileName = Path.GetFileName(uri.AbsolutePath);
        if (RouterRuleSetSourceFormats.DetectGeoDatFormat(uri) is { } geoDat) return geoDat;
        if (fileName.EndsWith(".srs", StringComparison.OrdinalIgnoreCase)) return RouterRuleSetSourceFormat.SingBoxSrs;
        if (fileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ||
            await RouterRuleSetFileValidator.IsValidAsync(path, RouterRuleSetFormat.Source, token))
            return RouterRuleSetSourceFormat.SingBoxJson;
        if (fileName.EndsWith(".adguard", StringComparison.OrdinalIgnoreCase))
            return RouterRuleSetSourceFormat.AdGuardFilter;
        await using var stream = File.OpenRead(path);
        using var reader = new StreamReader(stream);
        while (await reader.ReadLineAsync(token) is { } line) {
            var item = line.AsSpan().Trim();
            if (item.IsEmpty || item[0] == '#') continue;
            if (item.StartsWith("||") || item.StartsWith("@@") || item[0] is '!' or '[')
                return RouterRuleSetSourceFormat.AdGuardFilter;
            break;
        }

        return RouterRuleSetSourceFormat.PlainTextList;
    }

    private static string WithPrefix(RouterRuleSetSource source, string category) {
        return string.IsNullOrWhiteSpace(source.TagPrefix) ? category : $"{source.TagPrefix}:{category}";
    }

    private static string RequireTag(string? tag) {
        return !string.IsNullOrWhiteSpace(tag)
            ? tag
            : throw new InvalidDataException("A tag name is required for this source");
    }

    private static RouterPreparedRuleSetSource Single(string tag,
        Func<string, CancellationToken, Task<RouterRuntimeRuleSet>> compile) {
        return new RouterPreparedRuleSetSource([new RouterRuleSetTag { Tag = tag }], compile);
    }

    private static void ValidateTargets(RouterRuleTargetParseResult targets) {
        if (targets.Errors.FirstOrDefault() is { } error)
            throw new InvalidDataException($"Line {error.LineNumber}: {error.Message}");
    }

    private static async Task ValidateAsync(string path, RouterRuleSetFormat format, CancellationToken token) {
        if (!await RouterRuleSetFileValidator.IsValidAsync(path, format, token))
            throw new InvalidDataException($"Invalid sing-box rule-set {format} data");
    }
}