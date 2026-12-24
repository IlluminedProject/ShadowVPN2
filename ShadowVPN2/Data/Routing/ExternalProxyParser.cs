using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Exceptions;

namespace ShadowVPN2.Data.Routing;

public static class ExternalProxyParser {
    private static readonly HashSet<string> SingBoxTypes = new(StringComparer.OrdinalIgnoreCase) {
        "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria2", "tuic", "anytls", "naive", "ssh",
        "shadowtls", "hysteria"
    };

    private static readonly HashSet<string> IgnoredSingBoxTypes = new(StringComparer.OrdinalIgnoreCase) {
        "direct", "block", "dns", "selector", "urltest", "bridge"
    };

    public static ExternalProxyParseResult Parse(string input) {
        if (string.IsNullOrWhiteSpace(input))
            throw new ArgumentException("Enter a proxy URI or JSON configuration.", nameof(input));

        var trimmed = input.Trim();
        if (trimmed.StartsWith("throne://", StringComparison.OrdinalIgnoreCase))
            return ParseThrone(trimmed);
        if (trimmed.StartsWith("{", StringComparison.Ordinal))
            return ParseJson(trimmed, "json", null);

        var candidates = new List<ParsedExternalProxyCandidate>();
        var warnings = new List<string>();
        foreach (var line in trimmed.Split(['\r', '\n'],
                     StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) {
            try { candidates.Add(ParseUri(line)); }
            catch { warnings.Add("An unsupported or invalid proxy URI was skipped."); }
        }

        if (candidates.Count == 0)
            throw new ArgumentException("No valid proxy outbounds were found in the supplied input.", nameof(input));
        return new ExternalProxyParseResult("share-uri", candidates, warnings.Distinct().ToArray());
    }

    private static ExternalProxyParseResult ParseThrone(string input) {
        var marker = input.IndexOf("add/", StringComparison.OrdinalIgnoreCase);
        if (marker < 0) throw InvalidInput();
        JsonObject wrapper;
        try { wrapper = JsonNode.Parse(DecodeBase64(input[(marker + 4)..])) as JsonObject ?? throw InvalidInput(); }
        catch { throw InvalidInput(); }

        var config = Text(wrapper["config"]);
        if (string.IsNullOrWhiteSpace(config)) throw InvalidInput();
        var name = Text(wrapper["name"]);
        var result = ParseJson(config, "throne", name);
        var subtype = Text(wrapper["subtype"]);
        var format = subtype?.Contains("xray", StringComparison.OrdinalIgnoreCase) == true ? "throne-xray" :
            subtype?.Contains("sing", StringComparison.OrdinalIgnoreCase) == true ? "throne-singbox" :
            result.DetectedFormat;
        return result with { DetectedFormat = format };
    }

    private static ExternalProxyParseResult ParseJson(string json, string format, string? fallbackName) {
        JsonNode root;
        try { root = JsonNode.Parse(json) ?? throw InvalidInput(); }
        catch { throw InvalidInput(); }

        if (root is not JsonObject obj) throw InvalidInput();
        var isXray = obj.ContainsKey("protocol") || (obj["outbounds"] is JsonArray xa &&
                                                     xa.Any(n => n is JsonObject o && o.ContainsKey("protocol")));
        var resultFormat = isXray
            ? format.StartsWith("throne", StringComparison.Ordinal) ? "throne-xray" : "xray"
            : format.StartsWith("throne", StringComparison.Ordinal)
                ? "throne-singbox"
                : "sing-box";
        var list = obj["outbounds"] is JsonArray outbounds
            ? outbounds.OfType<JsonObject>().ToList()
            : [obj];
        var candidates = new List<ParsedExternalProxyCandidate>();
        var warnings = new List<string>();
        foreach (var outbound in list) {
            var proto = Text(outbound[isXray ? "protocol" : "type"]);
            if (string.IsNullOrWhiteSpace(proto)) continue;
            var sourceTag = Text(outbound["tag"]);
            var candidateName = list.Count > 1 && !string.IsNullOrWhiteSpace(fallbackName) &&
                                !string.IsNullOrWhiteSpace(sourceTag)
                ? $"{fallbackName} ({sourceTag})"
                : fallbackName;
            if (isXray) {
                if (new[] { "freedom", "blackhole", "dns", "loopback" }.Contains(proto,
                        StringComparer.OrdinalIgnoreCase)) continue;
                try { candidates.Add(ConvertXray(outbound, candidateName)); }
                catch (ArgumentException) { warnings.Add("An unsupported or incomplete outbound was skipped."); }
            }
            else {
                if (IgnoredSingBoxTypes.Contains(proto)) continue;
                if (!SingBoxTypes.Contains(proto)) {
                    warnings.Add("An unsupported outbound type was skipped.");
                    continue;
                }

                candidates.Add(ConvertSingBox(outbound, candidateName));
            }
        }

        if (isXray && new[] { "routing", "dns", "burstObservatory", "balancers" }.Any(obj.ContainsKey))
            warnings.Add("Routing, DNS, and observatory settings were ignored.");
        if (!isXray && new[] { "routing", "dns", "inbounds" }.Any(obj.ContainsKey))
            warnings.Add("Routing, DNS, and inbound settings were ignored.");
        if (candidates.Count == 0)
            throw new ArgumentException("No valid proxy outbounds were found in the supplied configuration.", "input");
        return new ExternalProxyParseResult(resultFormat, candidates, warnings.Distinct().ToArray());
    }

    internal static IReadOnlyList<ExternalProxyCandidateResponse> ParseCandidates(string input) {
        try {
            return Parse(input).Candidates.Select(candidate => {
                var normalized = NormalizeOutbound(candidate.OutboundJson);
                return new ExternalProxyCandidateResponse(candidate.SuggestedName, normalized.Protocol,
                    Endpoint(normalized), normalized.OutboundJson);
            }).ToArray();
        }
        catch (Exception exception) when (exception is ArgumentException or JsonException or InvalidOperationException
                                              or FormatException) {
            throw new AppException(StatusCodes.Status400BadRequest, "Invalid external proxy input.");
        }
    }

    internal static ParsedExternalProxyCandidate NormalizeOutbound(string input) {
        var node = JsonNode.Parse(input) as JsonObject;
        if (node is null || node["type"] is not JsonValue typeValue ||
            !typeValue.TryGetValue<string>(out var type) || !SingBoxTypes.Contains(type) ||
            node["server"] is not JsonValue serverValue || !serverValue.TryGetValue<string>(out var server) ||
            string.IsNullOrWhiteSpace(server) || node["server_port"] is not JsonValue portValue ||
            !portValue.TryGetValue<int>(out var port) || port is < 1 or > 65535)
            throw InvalidInput();
        node["type"] = type.ToLowerInvariant();
        return ConvertSingBox(node, null);
    }

    internal static string Endpoint(ParsedExternalProxyCandidate candidate) {
        return
            $"{(candidate.Server?.Contains(':') == true ? $"[{candidate.Server.Trim('[', ']')}]" : candidate.Server)}:{candidate.ServerPort}";
    }

    private static ParsedExternalProxyCandidate ConvertSingBox(JsonObject source, string? fallbackName) {
        var node = (JsonObject)source.DeepClone();
        var warnings = new List<string>();
        var tag = Text(node["tag"]);
        var protocol = Text(node["type"]) ?? "proxy";
        foreach (var key in new[] {
                     "tag", "detour", "bind_interface", "inet4_bind_address", "inet6_bind_address", "routing_mark"
                 }) {
            if (node.Remove(key) && key is "detour" or "bind_interface" or "inet4_bind_address" or "inet6_bind_address")
                warnings.Add("A detour or bind setting was removed.");
        }

        var server = Text(node["server"]);
        var port = Int(node["server_port"]);
        var transport = Text(node["transport"]?["type"]);
        var security = node["tls"]?["enabled"]?.GetValue<bool>() == true ? "tls" : null;
        return Candidate(fallbackName ?? tag ?? EndpointName(protocol, server, port), tag, protocol, server, port,
            transport, security, node, warnings);
    }

    private static ParsedExternalProxyCandidate ConvertXray(JsonObject source, string? fallbackName) {
        var protocol = Text(source["protocol"])?.ToLowerInvariant() ?? "";
        var settings = source["settings"] as JsonObject ?? new JsonObject();
        var serverEntry = (settings["vnext"] as JsonArray)?.FirstOrDefault() as JsonObject ??
                          (settings["servers"] as JsonArray)?.FirstOrDefault() as JsonObject;
        if (serverEntry is null) throw InvalidInput();
        var user = (serverEntry["users"] as JsonArray)?.FirstOrDefault() as JsonObject ?? serverEntry;
        var outbound = new JsonObject {
            ["type"] = protocol, ["server"] = Clone(serverEntry["address"]),
            ["server_port"] = Clone(serverEntry["port"])
        };
        switch (protocol) {
            case "vless":
                outbound["uuid"] = Clone(user["id"]);
                Copy(user, outbound, "flow", "flow");
                Copy(user, outbound, "encryption", "encryption");
                if (Text(outbound["encryption"]) is "none" or "") outbound.Remove("encryption");
                break;
            case "vmess":
                outbound["uuid"] = Clone(user["id"]);
                Copy(user, outbound, "security", "security");
                Copy(user, outbound, "alterId", "alter_id");
                break;
            case "trojan":
            case "shadowsocks":
            case "socks":
            case "http":
                Copy(serverEntry, outbound, "password", "password");
                Copy(serverEntry, outbound, "method", "method");
                Copy(serverEntry, outbound, "address", "server");
                if (protocol is "socks" or "http") {
                    var u = (serverEntry["users"] as JsonArray)?.FirstOrDefault() as JsonObject;
                    Copy(u, outbound, "user", "username");
                    Copy(u, outbound, "pass", "password");
                }

                break;
            default: throw InvalidInput();
        }

        var warnings = new List<string>();
        string? transportName = null, securityName = null;
        var stream = source["streamSettings"] as JsonObject;
        if (stream is not null) {
            securityName = Text(stream["security"]);
            var tlsSettings = stream["tlsSettings"] as JsonObject;
            var reality = stream["realitySettings"] as JsonObject;
            if (securityName is "tls" or "reality") {
                var tls = new JsonObject { ["enabled"] = true };
                var tlsSource = securityName == "reality" ? reality : tlsSettings;
                Put(tls, "server_name", tlsSource?["serverName"]);
                if (securityName == "tls") {
                    Put(tls, "alpn", tlsSettings?["alpn"]);
                    if (Bool(tlsSettings?["allowInsecure"])) tls["insecure"] = true;
                }

                var fp = Text(tlsSource?["fingerprint"]);
                if (!string.IsNullOrWhiteSpace(fp))
                    tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp };
                if (securityName == "reality") {
                    var realityTls = new JsonObject { ["enabled"] = true };
                    Put(realityTls, "public_key", reality?["publicKey"] ?? reality?["public_key"]);
                    Put(realityTls, "short_id", reality?["shortId"] ?? reality?["short_id"]);
                    tls["reality"] = realityTls;
                    if (!string.IsNullOrEmpty(Text(reality?["spiderX"])))
                        warnings.Add("Xray spiderX is not supported and was ignored.");
                }

                outbound["tls"] = tls;
            }

            var network = Text(stream["network"])?.ToLowerInvariant();
            var ts = network switch {
                "ws" => stream["wsSettings"] as JsonObject,
                "grpc" => stream["grpcSettings"] as JsonObject,
                "httpupgrade" => stream["httpupgradeSettings"] as JsonObject,
                "xhttp" or "splithttp" => stream["xhttpSettings"] as JsonObject,
                _ => null
            };
            if (network is "tcp" or "raw") {
                if (Text((stream["tcpSettings"] as JsonObject)?["header"]?["type"]) == "http")
                    warnings.Add("The Xray TCP HTTP header was ignored.");
            }
            else if (network is "ws" or "grpc" or "httpupgrade" or "xhttp" or "splithttp") {
                transportName = network is "splithttp" ? "xhttp" : network;
                var transport = new JsonObject { ["type"] = transportName };
                if (network == "ws") {
                    Put(transport, "path", ts?["path"]);
                    Put(transport, "headers", ts?["headers"]);
                }
                else if (network == "grpc") Put(transport, "service_name", ts?["serviceName"]);
                else if (network == "httpupgrade") {
                    Put(transport, "host", ts?["host"]);
                    Put(transport, "path", ts?["path"]);
                    Put(transport, "headers", ts?["headers"]);
                }
                else ConvertXhttp(ts, transport, warnings);

                outbound["transport"] = transport;
            }

            var sockopt = stream["sockopt"] as JsonObject;
            if (Bool(sockopt?["tcpFastOpen"])) outbound["tcp_fast_open"] = true;
            if (sockopt is not null && sockopt.Any(kv => kv.Key != "tcpFastOpen" && !IsDefault(kv.Value)))
                warnings.Add("Unsupported Xray socket options were ignored.");
        }

        var tag = Text(source["tag"]);
        return Candidate(
            fallbackName ?? tag ?? EndpointName(protocol, Text(outbound["server"]), Int(outbound["server_port"])), tag,
            protocol, Text(outbound["server"]), Int(outbound["server_port"]), transportName, securityName, outbound,
            warnings);
    }

    private static void ConvertXhttp(JsonObject? source, JsonObject target, List<string> warnings) {
        if (source is null) return;
        foreach (var (from, to) in new[] { ("host", "host"), ("path", "path"), ("mode", "mode") })
            Put(target, to, source[from]);
        var extra = source["extra"] as JsonObject;
        var strings = new[] {
            ("xPaddingBytes", "x_padding_bytes"), ("sessionPlacement", "session_placement"),
            ("sessionKey", "session_key"), ("seqPlacement", "seq_placement"), ("seqKey", "seq_key"),
            ("sessionTable", "session_table"), ("sessionLength", "session_length"),
            ("uplinkDataPlacement", "uplink_data_placement"), ("uplinkDataKey", "uplink_data_key"),
            ("uplinkChunkSize", "uplink_chunk_size"), ("uplinkHTTPMethod", "uplink_http_method"),
            ("xPaddingKey", "x_padding_key"), ("xPaddingHeader", "x_padding_header"),
            ("xPaddingPlacement", "x_padding_placement"), ("xPaddingMethod", "x_padding_method"),
            ("scMaxEachPostBytes", "sc_max_each_post_bytes"), ("scMinPostsIntervalMs", "sc_min_posts_interval_ms"),
            ("scStreamUpServerSecs", "sc_stream_up_server_secs")
        };
        var bools = new[] {
            ("noGRPCHeader", "no_grpc_header"), ("xPaddingObfsMode", "x_padding_obfs_mode"),
            ("noSSEHeader", "no_sse_header")
        };
        var ints = new[] {
            ("scMaxConcurrentPosts", "sc_max_concurrent_posts"), ("serverMaxHeaderBytes", "server_max_header_bytes"),
            ("scMaxBufferedPosts", "sc_max_buffered_posts")
        };
        foreach (var (from, to) in strings) PutString(target, to, extra?[from]);
        foreach (var (from, to) in bools) Put(target, to, extra?[from]);
        foreach (var (from, to) in ints) Put(target, to, extra?[from]);
        Put(target, "headers", extra?["headers"]);
        if (extra?["xmux"] is JsonObject xmux) {
            var m = new JsonObject();
            var xmuxFields = new[] {
                ("maxConcurrency", "max_concurrency"), ("maxConnections", "max_connections"),
                ("cMaxReuseTimes", "c_max_reuse_times"), ("hMaxRequestTimes", "h_max_request_times"),
                ("hMaxReusableSecs", "h_max_reusable_secs"), ("hKeepAlivePeriod", "h_keep_alive_period")
            };
            foreach (var (from, to) in xmuxFields) Put(m, to, xmux[from]);
            if (m.Count > 0) target["xmux"] = m;
            var supportedXmux = xmuxFields.Select(x => x.Item1).ToHashSet(StringComparer.Ordinal);
            if (xmux.Any(kv => !supportedXmux.Contains(kv.Key)))
                warnings.Add("Unsupported Xray XHTTP settings were ignored.");
        }

        var supported = strings.Select(x => x.Item1).Concat(bools.Select(x => x.Item1))
            .Concat(ints.Select(x => x.Item1)).Concat(["headers", "xmux"]).ToHashSet(StringComparer.Ordinal);
        if (extra is not null && extra.Any(kv => !supported.Contains(kv.Key)))
            warnings.Add("Unsupported Xray XHTTP settings were ignored.");
    }

    private static ParsedExternalProxyCandidate ParseUri(string input) {
        var hash = input.IndexOf('#');
        var name = hash >= 0 ? Uri.UnescapeDataString(input[(hash + 1)..]) : null;
        var raw = hash >= 0 ? input[..hash] : input;
        var schemeEnd = raw.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 1) throw InvalidInput();
        var scheme = raw[..schemeEnd].ToLowerInvariant();
        if (scheme == "vmess") return ParseVmess(raw, name);
        if (scheme == "ss") return ParseShadowsocks(raw, name);
        if (!new[] { "vless", "trojan", "socks", "socks5", "http", "https", "hy2", "hysteria2", "tuic" }
                .Contains(scheme)) throw InvalidInput();
        var body = raw[(schemeEnd + 3)..];
        var queryIndex = body.IndexOf('?');
        var query = queryIndex >= 0 ? body[(queryIndex + 1)..] : "";
        if (queryIndex >= 0) body = body[..queryIndex];
        var at = body.LastIndexOf('@');
        var userinfo = at >= 0 ? body[..at] : "";
        var authority = at >= 0 ? body[(at + 1)..] : body;
        if (authority.StartsWith("//", StringComparison.Ordinal)) authority = authority[2..];
        if (!Uri.TryCreate("http://" + authority, UriKind.Absolute, out var uri) || uri.Port < 1) throw InvalidInput();
        var host = uri.Host;
        var port = uri.Port;
        var q = ParseQuery(query);
        var outbound = new JsonObject {
            ["type"] = scheme switch { "socks5" => "socks", "hy2" => "hysteria2", "https" => "http", _ => scheme },
            ["server"] = host, ["server_port"] = port
        };
        var protocol = Text(outbound["type"])!;
        if (userinfo.Length > 0) {
            var decoded = Uri.UnescapeDataString(userinfo);
            if (!decoded.Contains(':')) {
                try {
                    var base64 = DecodeBase64(decoded);
                    if (base64.Contains(':')) decoded = base64;
                }
                catch { }
            }

            var colon = decoded.IndexOf(':');
            var user = colon >= 0 ? decoded[..colon] : decoded;
            var pass = colon >= 0 ? decoded[(colon + 1)..] : "";
            if (protocol == "vless") outbound["uuid"] = user;
            else if (protocol == "tuic") {
                outbound["uuid"] = user;
                outbound["password"] = pass;
            }
            else if (protocol == "trojan" || protocol is "hysteria2") outbound["password"] = decoded;
            else {
                if (user.Length > 0) outbound["username"] = user;
                if (pass.Length > 0) outbound["password"] = pass;
            }
        }

        string? transport = null, security = null;
        if (protocol == "vless") {
            Put(outbound, "flow", q.GetValueOrDefault("flow"));
            Put(outbound, "encryption", q.GetValueOrDefault("encryption"));
            Put(outbound, "packet_encoding", q.GetValueOrDefault("packetEncoding"));
            if (Text(outbound["encryption"]) is "none" or "") outbound.Remove("encryption");
        }

        if (protocol is "vless" or "trojan" or "http" &&
            (q.ContainsKey("security") || scheme == "https" || q.ContainsKey("sni"))) {
            var enabled = scheme == "https" || q.GetValueOrDefault("security") is "tls" or "reality" ||
                          q.ContainsKey("sni");
            if (enabled) {
                security = q.GetValueOrDefault("security") ?? "tls";
                var tls = new JsonObject { ["enabled"] = true };
                Put(tls, "server_name", q.GetValueOrDefault("sni"));
                Put(tls, "alpn", q.GetValueOrDefault("alpn"));
                if (BoolValue(q.GetValueOrDefault("allowInsecure") ?? q.GetValueOrDefault("insecure")))
                    tls["insecure"] = true;
                var fp = q.GetValueOrDefault("fp");
                if (!string.IsNullOrEmpty(fp))
                    tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp };
                if (security == "reality") {
                    var r = new JsonObject { ["enabled"] = true };
                    Put(r, "public_key", q.GetValueOrDefault("pbk"));
                    Put(r, "short_id", q.GetValueOrDefault("sid"));
                    tls["reality"] = r;
                }

                outbound["tls"] = tls;
            }
        }

        if (protocol is "socks" or "http") {
            if (scheme == "https") {
                security = "tls";
                outbound["tls"] = new JsonObject { ["enabled"] = true };
            }
        }

        if (protocol == "hysteria2") {
            var tls = new JsonObject { ["enabled"] = true };
            Put(tls, "server_name", q.GetValueOrDefault("sni"));
            Put(tls, "alpn", q.GetValueOrDefault("alpn"));
            if (BoolValue(q.GetValueOrDefault("insecure"))) tls["insecure"] = true;
            outbound["tls"] = tls;
            var obfs = q.GetValueOrDefault("obfs");
            if (!string.IsNullOrEmpty(obfs)) {
                var o = new JsonObject { ["type"] = obfs };
                Put(o, "password", q.GetValueOrDefault("obfs-password"));
                outbound["obfs"] = o;
            }

            security = "tls";
        }

        if (protocol == "tuic") {
            Put(outbound, "congestion_control", q.GetValueOrDefault("congestion_control"));
            Put(outbound, "udp_relay_mode", q.GetValueOrDefault("udp_relay_mode"));
            var tls = new JsonObject { ["enabled"] = true };
            Put(tls, "server_name", q.GetValueOrDefault("sni"));
            Put(tls, "alpn", q.GetValueOrDefault("alpn"));
            if (BoolValue(q.GetValueOrDefault("allow_insecure"))) tls["insecure"] = true;
            outbound["tls"] = tls;
            security = "tls";
        }

        var net = q.GetValueOrDefault("type");
        if (net is "ws" or "grpc" or "httpupgrade") {
            transport = net;
            var t = new JsonObject { ["type"] = net };
            if (net == "ws" || net == "httpupgrade") {
                Put(t, "path", q.GetValueOrDefault("path"));
                var h = q.GetValueOrDefault("host");
                if (!string.IsNullOrEmpty(h)) t["headers"] = new JsonObject { ["Host"] = h };
            }

            if (net == "grpc") Put(t, "service_name", q.GetValueOrDefault("serviceName"));
            outbound["transport"] = t;
        }

        var warnings = new List<string>();
        var tag = name;
        return Candidate(name ?? EndpointName(protocol, host, port), tag, protocol, host, port, transport, security,
            outbound, warnings);
    }

    private static ParsedExternalProxyCandidate ParseVmess(string raw, string? name) {
        JsonObject data;
        try {
            data =
                JsonNode.Parse(DecodeBase64(raw[(raw.IndexOf("://", StringComparison.Ordinal) + 3)..])) as JsonObject ??
                throw InvalidInput();
        }
        catch { throw InvalidInput(); }

        var host = Text(data["add"]);
        var port = Int(data["port"]);
        var outbound = new JsonObject
            { ["type"] = "vmess", ["server"] = host, ["server_port"] = port, ["uuid"] = Clone(data["id"]) };
        Put(outbound, "security", data["scy"]);
        Put(outbound, "alter_id", data["aid"]);
        string? transport = null, security = null;
        var tlsFlag = Text(data["tls"]);
        if (!string.IsNullOrEmpty(tlsFlag) && tlsFlag != "none") {
            security = "tls";
            var tls = new JsonObject { ["enabled"] = true };
            Put(tls, "server_name", data["sni"]);
            Put(tls, "alpn", data["alpn"]);
            if (!string.IsNullOrEmpty(Text(data["fp"])))
                tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = Clone(data["fp"]) };
            outbound["tls"] = tls;
        }

        var net = Text(data["net"]);
        if (net == "ws") {
            transport = "ws";
            var t = new JsonObject { ["type"] = "ws" };
            Put(t, "path", data["path"]);
            var h = Text(data["host"]);
            if (!string.IsNullOrEmpty(h)) t["headers"] = new JsonObject { ["Host"] = h };
            outbound["transport"] = t;
        }
        else if (net == "grpc") {
            transport = "grpc";
            var t = new JsonObject { ["type"] = "grpc" };
            Put(t, "service_name", data["path"]);
            outbound["transport"] = t;
        }

        return Candidate(name ?? Text(data["ps"]) ?? EndpointName("vmess", host, port), null, "vmess", host, port,
            transport, security, outbound, []);
    }

    private static ParsedExternalProxyCandidate ParseShadowsocks(string raw, string? name) {
        var content = raw[(raw.IndexOf("://", StringComparison.Ordinal) + 3)..];
        string method, password, server;
        int port;
        var at = content.IndexOf('@');
        if (at >= 0) {
            var auth = DecodeBase64(content[..at]);
            var colon = auth.IndexOf(':');
            if (colon < 0) throw InvalidInput();
            method = auth[..colon];
            password = auth[(colon + 1)..];
            var authority = content[(at + 1)..].Split('?')[0];
            if (!Uri.TryCreate("http://" + authority, UriKind.Absolute, out var uri) || uri.Port < 1)
                throw InvalidInput();
            server = uri.Host;
            port = uri.Port;
        }
        else {
            var decoded = DecodeBase64(content.Split('?')[0]);
            var split = decoded.LastIndexOf('@');
            if (split < 0) throw InvalidInput();
            var auth = decoded[..split];
            var colon = auth.IndexOf(':');
            if (colon < 0) throw InvalidInput();
            method = auth[..colon];
            password = auth[(colon + 1)..];
            var authority = decoded[(split + 1)..];
            if (!Uri.TryCreate("http://" + authority, UriKind.Absolute, out var uri) || uri.Port < 1)
                throw InvalidInput();
            server = uri.Host;
            port = uri.Port;
        }

        var outbound = new JsonObject {
            ["type"] = "shadowsocks", ["server"] = server, ["server_port"] = port, ["method"] = method,
            ["password"] = password
        };
        return Candidate(name ?? EndpointName("shadowsocks", server, port), null, "shadowsocks", server, port, null,
            null, outbound, []);
    }

    private static ParsedExternalProxyCandidate Candidate(string name, string? tag, string protocol, string? server,
        int? port, string? transport, string? security, JsonObject outbound, List<string> warnings) {
        foreach (var key in new[] {
                     "tag", "detour", "bind_interface", "inet4_bind_address", "inet6_bind_address", "routing_mark"
                 }) {
            if (outbound.Remove(key) &&
                key is "detour" or "bind_interface" or "inet4_bind_address" or "inet6_bind_address")
                warnings.Add("A detour or bind setting was removed.");
        }

        return new ParsedExternalProxyCandidate(name, tag, protocol, server, port, transport, security,
            outbound.ToJsonString(new JsonSerializerOptions { WriteIndented = false }), warnings.Distinct().ToArray());
    }

    private static Dictionary<string, string> ParseQuery(string query) {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in query.Split('&', StringSplitOptions.RemoveEmptyEntries)) {
            var i = item.IndexOf('=');
            var key = i < 0 ? item : item[..i];
            var value = i < 0 ? "" : item[(i + 1)..];
            values[Uri.UnescapeDataString(key.Replace('+', ' '))] = Uri.UnescapeDataString(value.Replace('+', ' '));
        }

        return values;
    }

    private static string DecodeBase64(string value) {
        value = Uri.UnescapeDataString(value);
        value = value.Replace('-', '+').Replace('_', '/');
        value = value.TrimEnd('=');
        value += new string('=', (4 - value.Length % 4) % 4);
        return Encoding.UTF8.GetString(Convert.FromBase64String(value));
    }

    private static JsonNode? Clone(JsonNode? node) {
        return node?.DeepClone();
    }

    private static string? Text(JsonNode? node) {
        if (node is null) return null;
        try { return node.GetValue<string>(); }
        catch { return node.ToJsonString().Trim('"'); }
    }

    private static int? Int(JsonNode? node) {
        if (node is null) return null;
        try { return node.GetValue<int>(); }
        catch { return int.TryParse(Text(node), out var n) ? n : null; }
    }

    private static bool Bool(JsonNode? node) {
        try { return node?.GetValue<bool>() == true; }
        catch { return false; }
    }

    private static bool BoolValue(string? value) {
        return value is "1" or "true" or "yes";
    }

    private static void Copy(JsonObject? from, JsonObject to, string source, string dest) {
        if (from?[source] is JsonNode n) to[dest] = Clone(n);
    }

    private static void Put(JsonObject target, string key, JsonNode? value) {
        if (value is not null) target[key] = Clone(value);
    }

    private static void Put(JsonObject target, string key, string? value) {
        if (!string.IsNullOrEmpty(value)) target[key] = value;
    }

    private static void PutString(JsonObject target, string key, JsonNode? value) {
        if (value is not null) target[key] = Text(value);
    }

    private static bool IsDefault(JsonNode? n) {
        return n is null || Text(n) is "" or "0" or "false" or "null";
    }

    private static string EndpointName(string protocol, string? server, int? port) {
        return server is null ? protocol : $"{protocol} {server}:{port}";
    }

    private static ArgumentException InvalidInput() {
        return new ArgumentException("The supplied proxy input could not be parsed.", "input");
    }
}