using System.Security.Cryptography;
using System.Text;

namespace ShadowVPN2.Contracts.Routing;

public static class RouterRuleSetRuntimeTag {
    public static string FromCanonical(string canonicalTag) {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonicalTag.ToUpperInvariant()));
        return "router-rs-" + Convert.ToHexStringLower(hash.AsSpan(0, 8));
    }
}