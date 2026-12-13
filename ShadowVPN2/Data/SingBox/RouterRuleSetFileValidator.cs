using System.Text.Json;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Data.SingBox;

internal static class RouterRuleSetFileValidator {
    private static readonly byte[] SrsSignature = "SRS"u8.ToArray();

    public static async Task<bool> IsValidAsync(string path, RouterRuleSetFormat format,
        CancellationToken cancellationToken = default) {
        if (!File.Exists(path)) return false;

        try {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                4096, true);
            return format == RouterRuleSetFormat.Binary
                ? await HasSrsSignatureAsync(stream, cancellationToken)
                : await HasValidSourceStructureAsync(stream, cancellationToken);
        }
        catch (IOException) {
            return false;
        }
        catch (UnauthorizedAccessException) {
            return false;
        }
        catch (JsonException) {
            return false;
        }
    }

    private static async Task<bool> HasSrsSignatureAsync(Stream stream, CancellationToken cancellationToken) {
        if (stream.Length <= SrsSignature.Length) return false;
        var header = new byte[SrsSignature.Length];
        var read = await stream.ReadAsync(header, cancellationToken);
        return read == SrsSignature.Length && header.AsSpan().SequenceEqual(SrsSignature);
    }

    private static async Task<bool> HasValidSourceStructureAsync(Stream stream, CancellationToken cancellationToken) {
        if (stream.Length == 0) return false;
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
        if (document.RootElement.ValueKind != JsonValueKind.Object) return false;
        if (!document.RootElement.TryGetProperty("version", out var version) ||
            version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out var versionNumber) ||
            versionNumber < 1)
            return false;
        if (!document.RootElement.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array)
            return false;
        return rules.EnumerateArray().All(rule => rule.ValueKind == JsonValueKind.Object);
    }
}