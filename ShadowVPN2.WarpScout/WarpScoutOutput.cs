using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.WarpScout;

internal static partial class WarpScoutOutput {
    // An absent option in the generated command means the pinned CLI's built-in default.
    internal const string DefaultI1 =
        "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>";

    internal const string DefaultServerName = "consumer-masque.cloudflareclient.com";
    internal const int MaxFindLine = 8192;

    private const string CommandPrefix = @"\A(?:\./)?[^\s/\\]+ scan -proto ";
    private const string I1Chain = @"(?:<(?:b 0x(?:[a-fA-F0-9]{2})+|r[c-d]? [0-9]{1,5}|t[sd])>)+";
    private const string FindSniCandidates = @"www\.(?:apple|google|microsoft)\.com|cdn\.jsdelivr\.net";

    internal static WarpScanEvent? ParseScanLine(ReadOnlyMemory<char> line) {
        if (line.Span.Trim().IsEmpty)
            return null;

        try {
            using var document = JsonDocument.Parse(line);
            var root = document.RootElement;
            return GetString(root, "event") switch {
                "progress" => ParseProgress(root),
                "endpoint" when root.TryGetProperty("endpoint", out var item) && ParseEndpoint(item) is { } endpoint
                    => new WarpScanEvent(Endpoint: endpoint),
                "done" when root.TryGetProperty("result", out var result) => ParseFinal(result),
                "error" when GetString(root, "error") is not null
                    => new WarpScanEvent(Error: "WarpScout reported a scan error."),
                _ => null
            };
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException) {
            return null;
        }
    }

    internal static WarpScanEvent?
        ParseFindLine(ReadOnlySpan<char> line, WarpScanOperation operation, string protocol) {
        line = line.Trim();
        if (line.IsEmpty || line.Length > MaxFindLine)
            return null;

        // The pinned CLI emits one generated scan command. Parse just its known fields, never execute it.
        var command = line.ToString();
        if (operation == WarpScanOperation.FindJunk) {
            var match = JunkCommand().Match(command);
            if (!match.Success || !TryGetUInt(match.Groups["jc"], out var jc) || jc is < 1 or > 128 ||
                !TryGetUInt(match.Groups["min"], out var jmin) || !TryGetUInt(match.Groups["max"], out var jmax) ||
                jmin > jmax || jmax > 1280)
                return null;

            var i1 = match.Groups["i1"];
            return new WarpScanEvent(BestAmneziaWg: new WarpAmneziaWgOptions {
                Jc = jc, Jmin = jmin, Jmax = jmax,
                I1 = i1.Success ? i1.Value : command.EndsWith("-i1 none", StringComparison.Ordinal) ? "" : DefaultI1
            });
        }

        if (operation == WarpScanOperation.FindSni) {
            var match = SniCommand().Match(command);
            if (!match.Success || !match.Groups["proto"].ValueSpan.SequenceEqual(protocol.AsSpan()))
                return null;
            var sni = match.Groups["sni"];
            return new WarpScanEvent(BestServerName: sni.Success ? sni.Value : DefaultServerName);
        }

        return null;
    }

    private static WarpScanEvent? ParseProgress(JsonElement root) {
        var phase = GetString(root, "phase") switch {
            "ports" => "ports",
            "tunnels" => "tunnels",
            "speed" => "speed",
            _ => null
        };
        var done = GetInt(root, "done");
        var total = GetInt(root, "total");
        return phase is not null && done is >= 0 && total is >= 0 && done <= total
            ? new WarpScanEvent(phase, done.Value, total.Value)
            : null;
    }

    private static WarpScanEvent? ParseFinal(JsonElement result) {
        if (result.ValueKind != JsonValueKind.Object || GetInt(result, "version") != 1 ||
            !result.TryGetProperty("working", out var working) || working.ValueKind != JsonValueKind.Array ||
            !result.TryGetProperty("torn", out var torn) || torn.ValueKind != JsonValueKind.Array)
            return null;

        List<WarpScanEndpoint> endpoints = [];
        foreach (var item in working.EnumerateArray()) {
            if (ParseEndpoint(item) is { } endpoint)
                endpoints.Add(endpoint);
        }

        foreach (var item in torn.EnumerateArray()) {
            if (ParseEndpoint(item, true) is { } endpoint)
                endpoints.Add(endpoint);
        }

        return new WarpScanEvent(FinalEndpoints: endpoints);
    }

    private static WarpScanEndpoint? ParseEndpoint(JsonElement item, bool torn = false) {
        var ip = GetString(item, "ip");
        var port = GetInt(item, "port");
        if (ip is not { Length: > 0 and <= 45 } || !IPAddress.TryParse(ip, out var address) ||
            (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0) ||
            port is not (>= 1 and <= 65535))
            return null;

        var measured = item.TryGetProperty("measured", out var measurement) &&
                       measurement.ValueKind == JsonValueKind.True;
        return new WarpScanEndpoint(address.ToString(), port.Value,
            GetCode(item, "node_country", 2) ?? GetCode(item, "seen_as", 2), GetCode(item, "node", 3),
            measured ? GetMetric(item, "loss_pct", 100) : null,
            measured ? GetMetric(item, "tun_ping_ms", double.MaxValue) : null,
            torn || (item.TryGetProperty("torn", out var flag) && flag.ValueKind == JsonValueKind.True));
    }

    private static string? GetCode(JsonElement item, string name, int length) {
        var code = GetString(item, name);
        if (code?.Length != length)
            return null;
        foreach (var letter in code) {
            if (letter is < 'A' or > 'Z')
                return null;
        }

        return code;
    }

    private static bool TryGetUInt(Group group, out uint number) {
        return uint.TryParse(group.ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out number);
    }

    private static double? GetMetric(JsonElement item, string name, double maximum) {
        return item.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.Number &&
               field.TryGetDouble(out var value) && double.IsFinite(value) && value >= 0 && value <= maximum
            ? value
            : null;
    }

    private static int? GetInt(JsonElement item, string name) {
        return item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var field) &&
               field.ValueKind == JsonValueKind.Number && field.TryGetInt32(out var value)
            ? value
            : null;
    }

    private static string? GetString(JsonElement item, string name) {
        return item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var field) &&
               field.ValueKind == JsonValueKind.String
            ? field.GetString()
            : null;
    }

    [GeneratedRegex(
        CommandPrefix +
        @"awg -jc (?<jc>[0-9]{1,3}) -jmin (?<min>[0-9]{1,4}) -jmax (?<max>[0-9]{1,4})(?: -i1 (?:none|""(?<i1>" +
        I1Chain + @")""))?\z", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex JunkCommand();

    [GeneratedRegex(CommandPrefix + @"(?<proto>masque(?:-h2)?)(?: -masque-sni (?<sni>" + FindSniCandidates + @"))?\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex SniCommand();

    internal static bool IsI1Chain(string value) {
        return value.Length <= MaxFindLine && I1Parameter().IsMatch(value);
    }

    [GeneratedRegex(@"\A" + I1Chain + @"\z", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex I1Parameter();
}