using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using ShadowVPN2.Contracts.Networking;

namespace ShadowVPN2.Contracts.Routing;

public static class RouterRuleTargetParser {
    public static RouterRuleTargetParseResult Parse(string? text) {
        var domains = new HashSet<string>(StringComparer.Ordinal);
        var suffixes = new HashSet<string>(StringComparer.Ordinal);
        var keywords = new HashSet<string>(StringComparer.Ordinal);
        var regexes = new HashSet<string>(StringComparer.Ordinal);
        var cidrs = new HashSet<string>(StringComparer.Ordinal);
        var tagSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var references = new List<RouterRuleSetReference>();
        var errors = new List<RouterRuleTargetParseError>();

        using var reader = new StringReader(text ?? string.Empty);
        for (var lineNumber = 1; reader.ReadLine() is { } rawLine; lineNumber++) {
            var commentStart = rawLine.IndexOf('#');
            var line = rawLine.AsSpan(0, commentStart < 0 ? rawLine.Length : commentStart).Trim();
            if (line.IsEmpty) continue;

            var separator = line.IndexOf(':');
            if (line[0] == '=') {
                AddDomain(domains, line[1..].Trim(), false);
            }
            else if (TryNormalizeCidr(line, out var cidr)) {
                cidrs.Add(cidr);
            }
            else if (separator < 0) {
                if (line.Contains('/')) AddError("Invalid IP address or CIDR");
                else AddDomain(suffixes, line, true);
            }
            else {
                var prefix = line[..separator].ToString().ToLowerInvariant();
                var value = line[(separator + 1)..].Trim();
                switch (prefix) {
                    case "domain":
                    case "suffix":
                        AddDomain(suffixes, value, true);
                        break;
                    case "full":
                        AddDomain(domains, value, false);
                        break;
                    case "keyword":
                        if (value.IsEmpty) AddError("Domain keyword is required");
                        else keywords.Add(value.ToString().ToLowerInvariant());
                        break;
                    case "regexp":
                        var pattern = value.ToString();
                        if (pattern.Length == 0 || !RouterGoRegexValidator.IsValid(pattern))
                            AddError("Invalid domain regular expression");
                        else regexes.Add(pattern);
                        break;
                    case "cidr":
                    case "ip":
                        if (TryNormalizeCidr(value, out cidr)) cidrs.Add(cidr);
                        else AddError("Invalid IP address or CIDR");
                        break;
                    default:
                        var tag = prefix == "ruleset" ? value : line;
                        if (!IsValidReferenceTag(tag)) {
                            AddError("Invalid rule-set tag");
                            break;
                        }

                        var tagText = tag.ToString();
                        if (tagSet.Add(tagText))
                            references.Add(new RouterRuleSetReference(tagText, lineNumber, rawLine));
                        break;
                }
            }

            void AddError(string message) {
                errors.Add(new RouterRuleTargetParseError(lineNumber, rawLine, message));
            }

            void AddDomain(HashSet<string> collection, ReadOnlySpan<char> value, bool suffix) {
                if (suffix && !value.IsEmpty && value[0] == '.') value = value[1..];
                try {
                    var name = HostName.Parse(value.ToString()).Value;
                    if (Uri.CheckHostName(name) == UriHostNameType.Dns) {
                        collection.Add(name);
                        return;
                    }
                }
                catch (ArgumentException) {
                    // Report the error with the original input line.
                }

                AddError(suffix ? "Invalid domain suffix" : "Invalid exact domain");
            }
        }

        return new RouterRuleTargetParseResult(domains.ToArray(), suffixes.ToArray(), keywords.ToArray(),
            regexes.ToArray(), cidrs.ToArray(), references.Select(reference => reference.Tag).ToArray(), references,
            errors);
    }

    public static bool IsReservedPrefix(string prefix) {
        return prefix.ToLowerInvariant() is
            "domain" or "suffix" or "full" or "keyword" or "regexp" or "cidr" or "ip" or "ruleset";
    }

    internal static bool IsValidTag(ReadOnlySpan<char> value) {
        var separator = value.IndexOf(':');
        return separator < 0
            ? IsTagComponent(value, true)
            : IsTagComponent(value[..separator], true) &&
              IsTagComponent(value[(separator + 1)..], true);
    }

    internal static bool IsTagComponent(ReadOnlySpan<char> value, bool allowBang = false) {
        if (value.IsEmpty || value.SequenceEqual(".") || value.SequenceEqual("..")) return false;
        foreach (var character in value) {
            if (!char.IsAsciiLetterOrDigit(character) && character is not ('-' or '_' or '.') &&
                !(allowBang && character == '!')) return false;
        }

        return true;
    }

    private static bool IsValidReferenceTag(ReadOnlySpan<char> value) {
        var attributeStart = value.IndexOf('@');
        if (attributeStart < 0) return IsValidTag(value);
        var attribute = value[(attributeStart + 1)..];
        if (!attribute.IsEmpty && attribute[0] == '!') attribute = attribute[1..];
        return IsValidTag(value[..attributeStart]) && IsTagComponent(attribute);
    }

    private static bool TryNormalizeCidr(ReadOnlySpan<char> value, out string cidr) {
        cidr = string.Empty;
        var separator = value.IndexOf('/');
        var literal = separator < 0 ? value : value[..separator];
        if (!TryParseIpLiteral(literal, out var address)) return false;

        var bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = bits;
        if (separator >= 0 && (!int.TryParse(value[(separator + 1)..], NumberStyles.None,
                CultureInfo.InvariantCulture, out prefix) || prefix > bits)) return false;

        cidr = $"{address}/{prefix}";
        return true;
    }

    internal static bool TryParseIpLiteral(ReadOnlySpan<char> value, [NotNullWhen(true)] out IPAddress? address) {
        address = null;
        return (value.Contains(':') || value.Count('.') == 3) && !value.Contains('%') && !value.Contains('[') &&
               IPAddress.TryParse(value, out address);
    }
}