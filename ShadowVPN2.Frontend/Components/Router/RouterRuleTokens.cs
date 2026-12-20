using System.Net;
using System.Net.Sockets;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Frontend.Components.Router;

public sealed record RouterRuleToken(string Kind, string Value, bool IsValid, string? Error = null) {
    public string Text {
        get => $"{Kind}:{Value}";
    }
}

public sealed record RouterRuleTokenSuggestion(string Text, string Description, string? Metadata = null);

public static class RouterRuleTokens {
    private static readonly string[] Prefixes = [
        "domain:", "full:", "suffix:", "keyword:", "regexp:", "cidr:", "ruleset:", "port:", "proto:", "inbound:",
        "auth:"
    ];

    public static IReadOnlyList<RouterRuleToken> Parse(string input) {
        var tokens = new List<RouterRuleToken>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in input.Split(['\n', '\r'],
                     StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)) {
            var content = line.Split('#', 2)[0].Trim();
            if (content.Length == 0) continue;
            if (content.StartsWith("include:", StringComparison.OrdinalIgnoreCase)) {
                AddUnsupported(tokens, seen, "include", content["include:".Length..],
                    "include: is domain-list source syntax; add a configured rule set with ruleset:");
                continue;
            }

            var attributeStart = content.IndexOf(" @", StringComparison.Ordinal);
            var attributes = attributeStart < 0 ? string.Empty : content[attributeStart..];
            if (attributeStart >= 0) content = content[..attributeStart];
            foreach (var raw in content.Split(',',
                         StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)) {
                var separator = raw.IndexOf(':');
                var kind = separator < 0 ? string.Empty : raw[..separator].Trim().ToLowerInvariant();
                var value = separator < 0 ? raw.Trim() : raw[(separator + 1)..].Trim();
                var parsed = Validate(kind, value);
                var token = parsed with { Value = parsed.IsValid ? Normalize(kind, value) : value };
                if (seen.Add(token.Text)) tokens.Add(token);
            }

            foreach (var attribute in attributes.Split(' ',
                         StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)) {
                if (attribute.StartsWith('@') && seen.Add($"attribute:{attribute[1..]}")) {
                    tokens.Add(new RouterRuleToken("attribute", attribute[1..], false,
                        "domain-list-community @attributes filter source lists; they are not sing-box route conditions"));
                }
            }
        }

        return tokens;
    }

    public static IReadOnlyList<RouterRuleTokenSuggestion> Suggest(string input, IEnumerable<RouterRuleSet> ruleSets,
        IEnumerable<string>? inboundTags = null) {
        var query = input.Trim();
        var separator = query.IndexOf(':');
        var prefix = separator < 0 ? query : query[..(separator + 1)];
        var value = separator < 0 ? string.Empty : query[(separator + 1)..];
        IEnumerable<RouterRuleTokenSuggestion> candidates;

        if (prefix.Equals("proto:", StringComparison.OrdinalIgnoreCase)) {
            candidates = new[] { "http", "tls", "quic", "bittorrent" }.Select(protocol =>
                new RouterRuleTokenSuggestion($"proto:{protocol}",
                    "Protocol condition is not supported by this router"));
        }
        else if (prefix.Equals("ruleset:", StringComparison.OrdinalIgnoreCase)) {
            candidates = ruleSets.Select(set => new RouterRuleTokenSuggestion(
                $"ruleset:{set.Name}",
                $"{set.Source} · {set.Format}",
                set.CatalogName));
        }
        else if (prefix.Equals("inbound:", StringComparison.OrdinalIgnoreCase)) {
            candidates =
                (inboundTags ?? []).Select(tag => new RouterRuleTokenSuggestion($"inbound:{tag}", "Inbound tag"));
        }
        else if (prefix.Equals("auth:", StringComparison.OrdinalIgnoreCase)) {
            candidates = [];
        }
        else {
            candidates = Prefixes.Select(item => new RouterRuleTokenSuggestion(item, item switch {
                "domain:" => "Exact domain",
                "full:" => "Exact full domain (alias of domain:)",
                "suffix:" => "Domain and subdomains",
                "keyword:" => "Domain substring",
                "regexp:" => "Domain regular expression",
                "cidr:" => "IP address or CIDR",
                "inbound:" => "Inbound tag",
                "auth:" => "Authenticated user",
                "ruleset:" => "Configured router rule set",
                "proto:" => "Sniffed protocol",
                _ => "Destination port or range"
            }));
            if (separator >= 0) return [];
        }

        return candidates
            .Select(candidate => (Candidate: candidate,
                Rank: Rank(separator < 0 ? candidate.Text : candidate.Text[(candidate.Text.IndexOf(':') + 1)..],
                    separator < 0 ? query : value)))
            .Where(item => item.Rank < int.MaxValue)
            .OrderBy(item => item.Rank)
            .ThenBy(item => item.Candidate.Text, StringComparer.OrdinalIgnoreCase)
            .Select(item => item.Candidate)
            .ToArray();
    }

    private static void AddUnsupported(List<RouterRuleToken> tokens, HashSet<string> seen, string kind, string value,
        string error) {
        var token = new RouterRuleToken(kind, value.Trim(), false, error);
        if (seen.Add(token.Text)) tokens.Add(token);
    }

    private static RouterRuleToken Validate(string kind, string value) {
        if (string.IsNullOrWhiteSpace(value)) return new RouterRuleToken(kind, value, false, "A value is required");
        switch (kind) {
            case "domain":
            case "full":
                return IsDomain(value)
                    ? new RouterRuleToken(kind == "full" ? "domain" : kind, value, true)
                    : new RouterRuleToken(kind, value, false, "Enter a valid domain name");
            case "keyword":
                return new RouterRuleToken(kind, value, true);
            case "inbound":
            case "auth":
                return new RouterRuleToken(kind, value, true);
            case "regexp":
                return new RouterRuleToken(kind, value, true);
            case "include":
                return new RouterRuleToken(kind, value, false,
                    "include: is domain-list source syntax; use ruleset: for a configured rule set");
            case "suffix":
                var suffix = value.TrimStart('.');
                return IsDomain(suffix)
                    ? new RouterRuleToken(kind, suffix, true)
                    : new RouterRuleToken(kind, value, false, "Enter a valid domain suffix");
            case "cidr":
                var parts = value.Split('/', StringSplitOptions.TrimEntries);
                if (parts.Length is 1 or 2 && IPAddress.TryParse(parts[0], out var address) &&
                    (parts.Length == 1 || (int.TryParse(parts[1], out var bits) && bits >= 0 && bits <=
                        (address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128)))) {
                    return new RouterRuleToken(kind, value, true,
                        parts.Length == 1 ? "Single IP address; treated as a host route" : null);
                }

                return new RouterRuleToken(kind, value, false, "Enter an IPv4/IPv6 address or CIDR");
            case "port":
                var range = value.Split('-', StringSplitOptions.TrimEntries);
                if (range.Length is 1 or 2 && ushort.TryParse(range[0], out var from) && from > 0 &&
                    (range.Length == 1 || (ushort.TryParse(range[1], out var to) && to >= from)))
                    return new RouterRuleToken(kind, value, true);
                return new RouterRuleToken(kind, value, false, "Enter a port or ascending port range (1–65535)");
            case "ruleset":
                return new RouterRuleToken(kind, value, true);
            case "proto":
                return value.ToLowerInvariant() is "http" or "tls" or "quic" or "bittorrent"
                    ? new RouterRuleToken(kind, value.ToLowerInvariant(), true)
                    : new RouterRuleToken(kind, value, false, "Use http, tls, quic, or bittorrent");
            default:
                return new RouterRuleToken(kind, value, false,
                    "Unsupported condition prefix; use domain, full, suffix, keyword, cidr, port, or ruleset");
        }
    }

    private static string Normalize(string kind, string value) {
        return kind is "suffix" or "full" ? value.TrimStart('.') : value;
    }

    private static bool IsDomain(string value) {
        var domain = value.TrimEnd('.');
        return domain.Length is > 0 and <= 253 && domain.Split('.').All(label => label.Length is > 0 and <= 63 &&
            label[0] != '-' && label[^1] != '-' &&
            label.All(character => char.IsAsciiLetterOrDigit(character) || character == '-'));
    }

    private static int Rank(string candidate, string value) {
        if (value.Length > 0 && candidate.StartsWith(value, StringComparison.OrdinalIgnoreCase)) return 0;
        var separator = candidate.IndexOf(':');
        var candidateValue = separator < 0 ? candidate : candidate[(separator + 1)..];
        if (value.Length == 0) return 0;
        if (candidateValue.StartsWith(value, StringComparison.OrdinalIgnoreCase)) return 0;
        var index = candidateValue.IndexOf(value, StringComparison.OrdinalIgnoreCase);
        return index < 0 ? int.MaxValue : index + 1;
    }
}