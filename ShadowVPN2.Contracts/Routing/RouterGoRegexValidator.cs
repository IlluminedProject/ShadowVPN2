using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace ShadowVPN2.Contracts.Routing;

internal static class RouterGoRegexValidator {
    public static bool IsValid(string pattern) {
        // Translate syntax differences only for structural validation. The original pattern goes to Go.
        var translated = new StringBuilder(pattern.Length);
        var inClass = false;
        var classStart = -1;
        for (var i = 0; i < pattern.Length; i++) {
            var c = pattern[i];
            if (c == '\\') {
                if (++i == pattern.Length) return false;
                c = pattern[i];
                if (c == 'Q' && !inClass) {
                    var end = pattern.IndexOf("\\E", i + 1, StringComparison.Ordinal);
                    translated.Append(Regex.Escape(pattern[(i + 1)..(end < 0 ? pattern.Length : end)]));
                    i = end < 0 ? pattern.Length : end + 1;
                    continue;
                }

                if (char.IsAsciiDigit(c)) {
                    // Go accepts octal escapes, but a single nonzero digit denotes an unsupported backreference.
                    var start = i;
                    while (i + 1 < pattern.Length && i - start < 2 && pattern[i + 1] is >= '0' and <= '7') i++;
                    if (c > '7' || (c != '0' && i == start)) return false;
                    var codePoint = Convert.ToInt32(pattern[start..(i + 1)], 8);
                    translated.Append("\\u").Append(codePoint.ToString("X4", CultureInfo.InvariantCulture));
                    continue;
                }

                if (c is 'p' or 'P') {
                    if (++i == pattern.Length) return false;
                    if (pattern[i] == '{') {
                        var end = pattern.IndexOf('}', i + 1);
                        if (end < 0 || end == i + 1) return false;
                        i = end;
                    }
                    else if (!char.IsAsciiLetter(pattern[i])) return false;

                    translated.Append("\\p{L}");
                    continue;
                }

                if (c == 'x' && i + 1 < pattern.Length && pattern[i + 1] == '{') {
                    var end = pattern.IndexOf('}', i + 2);
                    if (end < 0 || !int.TryParse(pattern.AsSpan(i + 2, end - i - 2),
                            NumberStyles.AllowHexSpecifier, null, out var codePoint) ||
                        codePoint is < 0 or > 0x10ffff) return false;
                    translated.Append(codePoint <= 0xffff ? $"\\u{codePoint:X4}" : "a");
                    i = end;
                    continue;
                }

                if (char.IsAsciiLetter(c) && !"aftnrvAbBdDsSwWxz".Contains(c)) return false;
                if (inClass && c is 'A' or 'b' or 'B' or 'z') return false;
                translated.Append('\\').Append(c);
                continue;
            }

            if (inClass) {
                if (c == '[' && i + 1 < pattern.Length && pattern[i + 1] == ':') {
                    var end = pattern.IndexOf(":]", i + 2, StringComparison.Ordinal);
                    if (end < 0) return false;
                    var name = pattern[(i + 2)..end].TrimStart('^');
                    if (name is not ("alnum" or "alpha" or "ascii" or "blank" or "cntrl" or "digit" or
                        "graph" or "lower" or "print" or "punct" or "space" or "upper" or "word"
                        or "xdigit")) return false;
                    translated.Append("\\w");
                    i = end + 1;
                    continue;
                }

                if (c == ']' && (i == classStart || (i == classStart + 1 && pattern[classStart] == '^')))
                    translated.Append('\\');
                else if (c == ']') inClass = false;
                else if (c == '[') translated.Append('\\');
                translated.Append(c);
                continue;
            }

            if (c == '[') {
                inClass = true;
                classStart = i + 1;
            }

            if (c == '(' && i + 1 < pattern.Length && pattern[i + 1] == '?') {
                if (!TranslateGroup(pattern, ref i, translated)) return false;
                continue;
            }

            translated.Append(c);
        }

        if (inClass) return false;
        try {
            _ = new Regex(translated.ToString(), RegexOptions.CultureInvariant);
            return true;
        }
        catch (RegexParseException) {
            return false;
        }
    }

    private static bool TranslateGroup(string pattern, ref int index, StringBuilder translated) {
        var start = index + 2;
        if (start == pattern.Length) return false;
        var nameStart = pattern.AsSpan(start).StartsWith("P<", StringComparison.Ordinal) ? start + 2 :
            pattern[start] == '<' ? start + 1 : -1;
        if (nameStart >= 0) {
            var end = pattern.IndexOf('>', nameStart);
            if (end <= nameStart) return false;
            foreach (var c in pattern.AsSpan(nameStart, end - nameStart)) {
                if (!char.IsAsciiLetterOrDigit(c) && c != '_') return false;
            }

            translated.Append('(');
            index = end;
            return true;
        }

        var cursor = start;
        while (cursor < pattern.Length && pattern[cursor] is 'i' or 'm' or 's' or 'U') cursor++;
        if (cursor < pattern.Length && pattern[cursor] == '-') {
            var negativeStart = ++cursor;
            while (cursor < pattern.Length && pattern[cursor] is 'i' or 'm' or 's' or 'U') cursor++;
            if (cursor == negativeStart) return false;
        }

        if (cursor == pattern.Length) return false;
        if (pattern[cursor] == ':') translated.Append("(?:");
        else if (pattern[cursor] != ')' || cursor == start) return false;
        index = cursor;
        return true;
    }
}