using System.Security.Cryptography;
using System.Text.Json;

namespace ShadowVPN2.Contracts.Routing;

public static class RouterRuleSetSourceFingerprint {
    public static string Compute(RouterRuleSetSource source) {
        return Convert.ToHexStringLower(SHA256.HashData(
            JsonSerializer.SerializeToUtf8Bytes(new {
                source.Kind, source.Format, source.Url, source.TagPrefix,
                source.TagName, source.InlineContent
            })));
    }
}