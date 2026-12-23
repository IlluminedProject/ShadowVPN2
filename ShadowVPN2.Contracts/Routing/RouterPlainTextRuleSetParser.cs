using System.Text;

namespace ShadowVPN2.Contracts.Routing;

public static class RouterPlainTextRuleSetParser {
    public static RouterRuleTargetParseResult Parse(string? text) {
        using var reader = new StringReader(text ?? string.Empty);
        var original = new List<string>();
        var translated = new StringBuilder();
        var sourceLines = new List<int>();
        while (reader.ReadLine() is { } raw) {
            var index = original.Count;
            original.Add(raw);
            var comment = raw.IndexOf('#');
            var line = raw.AsSpan(0, comment < 0 ? raw.Length : comment).Trim();
            var separator = FindWhitespace(line);
            if (separator < line.Length && RouterRuleTargetParser.TryParseIpLiteral(line[..separator], out _)) {
                var aliases = line[separator..].TrimStart();
                while (!aliases.IsEmpty) {
                    var length = FindWhitespace(aliases);
                    translated.Append("full:").Append(aliases[..length]).AppendLine();
                    sourceLines.Add(index);
                    aliases = aliases[length..].TrimStart();
                }
            }
            else {
                // Some domain feeds contain bare suffixes with a stray opening quote.
                if (!line.IsEmpty && line[0] == '"')
                    translated.Append("suffix:").Append(line[1..]);
                else
                    translated.Append(line);
                translated.AppendLine();
                sourceLines.Add(index);
            }
        }

        var parsed = RouterRuleTargetParser.Parse(translated.ToString());
        var errors = parsed.Errors.Concat(parsed.RuleSetReferences.Select(reference =>
                new RouterRuleTargetParseError(reference.LineNumber, reference.RawLine,
                    "Rule-set references are not allowed in a text source")))
            .Select(error => {
                var index = sourceLines[error.LineNumber - 1];
                return new RouterRuleTargetParseError(index + 1, original[index], error.Message);
            }).OrderBy(error => error.LineNumber).ToArray();
        return parsed with { Errors = errors, RuleSetTags = [], RuleSetReferences = [] };
    }

    private static int FindWhitespace(ReadOnlySpan<char> value) {
        for (var i = 0; i < value.Length; i++) {
            if (char.IsWhiteSpace(value[i])) return i;
        }

        return value.Length;
    }
}