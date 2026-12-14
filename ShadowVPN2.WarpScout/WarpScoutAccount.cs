using System.Buffers;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.WarpScout;

internal static class WarpScoutAccount {
    private const string InvalidAccount = "WarpScout returned an invalid WARP account.";

    internal static async Task<string> ReadRegistrationAsync(string path, bool includeMasque, CancellationToken ct) {
        var buffer = ArrayPool<byte>.Shared.Rent(WarpAccountImportRequest.MaxBytes + 1);
        try {
            await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
            var length = await file.ReadAtLeastAsync(buffer.AsMemory(0, WarpAccountImportRequest.MaxBytes + 1),
                WarpAccountImportRequest.MaxBytes + 1, false, ct);
            if (length > WarpAccountImportRequest.MaxBytes)
                throw new ApplicationServiceException(HttpStatusCode.BadGateway, InvalidAccount);

            using var document = JsonDocument.Parse(buffer.AsMemory(0, length));
            var root = document.RootElement;
            if (!HasStrings(root, "id", "token", "private_key", "peer_public_key", "ipv4", "ipv6"))
                throw new ApplicationServiceException(HttpStatusCode.BadGateway, InvalidAccount);

            var hasMasque = root.TryGetProperty("masque", out var masque) && masque.ValueKind != JsonValueKind.Null;
            if (hasMasque ? !HasStrings(masque, "private_key", "peer_public_key", "ipv4", "ipv6") : includeMasque) {
                throw new ApplicationServiceException(HttpStatusCode.BadGateway,
                    "WarpScout could not register MASQUE credentials for this WARP account.");
            }

            if (root.TryGetProperty("reserved", out var reserved) && reserved.ValueKind != JsonValueKind.Null) {
                if (reserved.ValueKind != JsonValueKind.Array || reserved.GetArrayLength() != 3)
                    throw new ApplicationServiceException(HttpStatusCode.BadGateway, InvalidAccount);
                foreach (var value in reserved.EnumerateArray()) {
                    if (value.ValueKind != JsonValueKind.Number || !value.TryGetByte(out _))
                        throw new ApplicationServiceException(HttpStatusCode.BadGateway, InvalidAccount);
                }
            }

            return Encoding.UTF8.GetString(buffer, 0, length);
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or IOException
                                              or UnauthorizedAccessException) {
            throw new ApplicationServiceException(HttpStatusCode.BadGateway, InvalidAccount);
        }
        finally {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, WarpAccountImportRequest.MaxBytes + 1));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    internal static async Task WriteAsync(string path, WarpScoutCredentials account, bool masque,
        CancellationToken ct) {
        // The CLI validates the root WireGuard keys even for MASQUE. The scan does not use registration tokens.
        if (!account.HasWireGuard || (masque && !account.HasMasque)) {
            throw new ApplicationServiceException(HttpStatusCode.BadRequest,
                "The WARP account is missing credentials required by WarpScout.");
        }

        var fileOptions = new FileStreamOptions {
            Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None,
            Options = FileOptions.Asynchronous
        };
        if (!OperatingSystem.IsWindows())
            fileOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        try {
            await using var file = new FileStream(path, fileOptions);
            await JsonSerializer.SerializeAsync(file, new {
                private_key = account.WireGuardPrivateKey,
                peer_public_key = account.WireGuardPeerPublicKey,
                ipv4 = StripPrefix(account.WireGuardIpv4),
                ipv6 = StripPrefix(account.WireGuardIpv6),
                masque = masque
                    ? new {
                        private_key = account.MasquePrivateKey,
                        peer_public_key = account.MasquePeerPublicKey,
                        ipv4 = StripPrefix(account.MasqueIpv4),
                        ipv6 = StripPrefix(account.MasqueIpv6)
                    }
                    : null
            }, cancellationToken: ct);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) {
            throw new ApplicationServiceException(HttpStatusCode.ServiceUnavailable,
                "Could not write private WarpScout credentials.");
        }
    }

    private static string? StripPrefix(string? address) {
        var slash = address?.IndexOf('/') ?? -1;
        return slash >= 0 ? address![..slash] : address;
    }

    private static bool HasStrings(JsonElement element, params string[] properties) {
        if (element.ValueKind != JsonValueKind.Object)
            return false;
        foreach (var property in properties) {
            if (!element.TryGetProperty(property, out var value) || value.ValueKind != JsonValueKind.String ||
                string.IsNullOrWhiteSpace(value.GetString()))
                return false;
        }

        return true;
    }
}