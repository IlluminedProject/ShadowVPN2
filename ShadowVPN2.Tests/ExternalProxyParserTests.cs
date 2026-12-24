using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Exceptions;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class ExternalProxyParserTests {
    [Theory]
    [InlineData("123", "1080")]
    [InlineData("{}", "1080")]
    [InlineData("\"proxy.example\"", "\"1080\"")]
    [InlineData("\"proxy.example\"", "1080.5")]
    public void Rejects_outbounds_with_incorrect_endpoint_json_types(string server, string port) {
        var input = $$"""{"type":"socks","server":{{server}},"server_port":{{port}}}""";
        var error = Assert.Throws<AppException>(() => ExternalProxyParser.ParseCandidates(input));
        Assert.Equal(400, error.StatusCode);
    }

    [Fact]
    public void Parses_vless_reality_uri_and_decodes_fragment() {
        var result = ExternalProxyParser.Parse(
            "vless://123e4567-e89b-12d3-a456-426614174000@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=front.example&fp=firefox&pbk=public-key&sid=0123&packetEncoding=xudp#Test%20%F0%9F%8C%8D");
        var candidate = Assert.Single(result.Candidates);
        var outbound = JsonNode.Parse(candidate.OutboundJson)!.AsObject();

        Assert.Equal("Test 🌍", candidate.SuggestedName);
        Assert.Equal("vless", outbound["type"]!.GetValue<string>());
        Assert.Equal("123e4567-e89b-12d3-a456-426614174000", outbound["uuid"]!.GetValue<string>());
        Assert.Equal("xtls-rprx-vision", outbound["flow"]!.GetValue<string>());
        Assert.Equal("xudp", outbound["packet_encoding"]!.GetValue<string>());
        Assert.True(outbound["tls"]!["enabled"]!.GetValue<bool>());
        Assert.Equal("front.example", outbound["tls"]!["server_name"]!.GetValue<string>());
        Assert.Equal("firefox", outbound["tls"]!["utls"]!["fingerprint"]!.GetValue<string>());
        Assert.Equal("public-key", outbound["tls"]!["reality"]!["public_key"]!.GetValue<string>());
        Assert.Equal("0123", outbound["tls"]!["reality"]!["short_id"]!.GetValue<string>());
        Assert.Null(outbound["tag"]);
    }

    [Fact]
    public void Parses_throne_xray_and_maps_xhttp_settings() {
        const string config = """
                              {
                                "outbounds": [
                                  { "tag": "reality", "protocol": "vless", "settings": { "vnext": [{ "address": "reality.example", "port": 443, "users": [{ "id": "uuid-a", "encryption": "none", "flow": "xtls-rprx-vision" }] }] }, "streamSettings": { "network": "raw", "security": "reality", "realitySettings": { "serverName": "sni.example", "fingerprint": "chrome", "publicKey": "pk", "shortId": "sid" } } },
                                  { "tag": "xhttp", "protocol": "vless", "settings": { "vnext": [{ "address": "xhttp.example", "port": 8443, "users": [{ "id": "uuid-b" }] }] }, "streamSettings": { "network": "xhttp", "security": "tls", "tlsSettings": { "serverName": "x.example" }, "xhttpSettings": { "mode": "packet-up", "path": "/p", "host": "host.example", "extra": { "scMaxEachPostBytes": 1000, "scMinPostsIntervalMs": 20, "uplinkDataPlacement": "query", "uplinkHTTPMethod": "POST", "xPaddingBytes": "100-200", "xmux": { "maxConnections": 4, "hKeepAlivePeriod": 30, "cMaxLifetimeMs": 60000 } } } } },
                                  { "tag": "direct", "protocol": "freedom", "settings": {} },
                                  { "tag": "deny", "protocol": "blackhole", "settings": {} },
                                  { "tag": "dns", "protocol": "dns", "settings": {} },
                                  { "tag": "loop", "protocol": "loopback", "settings": {} }
                                ],
                                "routing": {}, "dns": {}, "burstObservatory": {}
                              }
                              """;
        var wrapper = "{\"name\":\"bundle\",\"subtype\":\"xray\",\"config\":" + JsonSerializer.Serialize(config) + "}";
        var input = "throne://add/" + Convert.ToBase64String(Encoding.UTF8.GetBytes(wrapper));
        var result = ExternalProxyParser.Parse(input);

        Assert.Equal("throne-xray", result.DetectedFormat);
        Assert.Equal(2, result.Candidates.Count);
        Assert.Contains(result.Warnings, warning => warning.Contains("Routing, DNS, and observatory"));
        var xhttpCandidate = Assert.Single(result.Candidates, candidate => candidate.SourceTag == "xhttp");
        Assert.Contains(xhttpCandidate.Warnings, warning => warning.Contains("Unsupported Xray XHTTP"));
        var outbound = JsonNode.Parse(xhttpCandidate.OutboundJson)!;
        var transport = outbound["transport"]!;
        Assert.Equal("xhttp", transport["type"]!.GetValue<string>());
        Assert.Equal("packet-up", transport["mode"]!.GetValue<string>());
        Assert.Equal("/p", transport["path"]!.GetValue<string>());
        Assert.Equal("host.example", transport["host"]!.GetValue<string>());
        Assert.Equal("1000", transport["sc_max_each_post_bytes"]!.GetValue<string>());
        Assert.Equal("20", transport["sc_min_posts_interval_ms"]!.GetValue<string>());
        Assert.Equal("query", transport["uplink_data_placement"]!.GetValue<string>());
        Assert.Equal("POST", transport["uplink_http_method"]!.GetValue<string>());
        Assert.Equal("100-200", transport["x_padding_bytes"]!.GetValue<string>());
        Assert.Equal(4, transport["xmux"]!["max_connections"]!.GetValue<int>());
        Assert.Equal(30, transport["xmux"]!["h_keep_alive_period"]!.GetValue<int>());
        Assert.Null(transport["xmux"]!["c_max_lifetime_ms"]);
    }

    [Fact]
    public void Parses_sing_box_outbound_and_full_config_removing_runtime_fields() {
        const string outboundJson =
            "{\"type\":\"socks\",\"tag\":\"edge\",\"server\":\"proxy.example\",\"server_port\":1080,\"detour\":\"other\",\"bind_interface\":\"eth0\"}";
        var single = Assert.Single(ExternalProxyParser.Parse(outboundJson).Candidates);
        var parsedOutbound = JsonNode.Parse(single.OutboundJson)!;
        Assert.Null(parsedOutbound["tag"]);
        Assert.Null(parsedOutbound["detour"]);
        Assert.Null(parsedOutbound["bind_interface"]);
        Assert.Contains(single.Warnings, warning => warning.Contains("detour or bind"));

        const string fullConfig =
            "{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"edge\",\"server\":\"proxy.example\",\"server_port\":443,\"uuid\":\"uuid\",\"detour\":\"direct\"},{\"type\":\"direct\",\"tag\":\"direct\"},{\"type\":\"block\"}],\"routing\":{},\"dns\":{},\"inbounds\":[]}";
        var full = ExternalProxyParser.Parse(fullConfig);
        Assert.Single(full.Candidates);
        Assert.Contains(full.Warnings, warning => warning.Contains("Routing, DNS, and inbound"));
        Assert.Contains(full.Candidates[0].Warnings, warning => warning.Contains("detour or bind"));
    }

    [Theory]
    [InlineData("vmess://eyJhZGQiOiJ2bWVzcy5leGFtcGxlIiwicG9ydCI6IjQ0MyIsImlkIjoidXVpZCIsInRscyI6InRscyJ9", "vmess")]
    [InlineData("trojan://password@trojan.example:443?sni=front.example", "trojan")]
    [InlineData("ss://YWVzLTI1Ni1nY206cGFzcw==@ss.example:8388", "shadowsocks")]
    [InlineData("hy2://password@hy2.example:443", "hysteria2")]
    [InlineData("tuic://uuid:password@tuic.example:443", "tuic")]
    [InlineData("socks5://user:password@socks.example:1080", "socks")]
    [InlineData("https://user:password@https.example:443", "http")]
    public void Parses_supported_proxy_schemes(string input, string protocol) {
        var candidate = Assert.Single(ExternalProxyParser.Parse(input).Candidates);
        Assert.Equal(protocol, candidate.Protocol);
        Assert.Equal(protocol, JsonNode.Parse(candidate.OutboundJson)!["type"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("")]
    [InlineData("not a proxy")]
    [InlineData("vless://private-secret@invalid host:443")]
    [InlineData("{invalid-json-secret")]
    public void Invalid_input_does_not_leak_input_into_errors(string input) {
        var exception = Assert.Throws<ArgumentException>(() => ExternalProxyParser.Parse(input));
        Assert.DoesNotContain("private-secret", exception.Message, StringComparison.Ordinal);
        if (input.Length > 0)
            Assert.DoesNotContain(input, exception.Message, StringComparison.Ordinal);
    }
}