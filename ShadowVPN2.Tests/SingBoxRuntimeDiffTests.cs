using System.Text.Json;
using ShadowVPN2.Data;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Data.SingBox.Models;
using Xunit;

namespace ShadowVPN2.Tests;

public class SingBoxRuntimeDiffTests {
    private static SingBoxConfig Config(string json) {
        return JsonSerializer.Deserialize<SingBoxConfig>(json,
            SingBoxService.SerializerOptions)!;
    }

    [Fact]
    public void SameConfig_IsNotRuntimeChange() {
        var json = """{"inbounds":[{"type":"hysteria2","tag":"hy2","users":[{"name":"a","password":"p"}]}]}""";
        Assert.False(SingBoxRuntimeDiff.IsRuntimeOnlyChange(Config(json), Config(json)));
    }

    [Fact]
    public void UsersOnlyChange_IsRuntimeChange() {
        var applied =
            """{"log":{"level":"info"},"inbounds":[{"type":"hysteria2","tag":"hy2","users":[{"name":"a","password":"p"}]}]}""";
        var candidate =
            """{"log":{"level":"info"},"inbounds":[{"type":"hysteria2","tag":"hy2","users":[{"name":"b","password":"p2"}]}]}""";
        Assert.True(SingBoxRuntimeDiff.IsRuntimeOnlyChange(Config(applied), Config(candidate)));
    }

    [Fact]
    public void PeersOnlyChange_IsRuntimeChange() {
        var applied =
            """{"endpoints":[{"type":"wireguard","tag":"wg","private_key":"k","peers":[{"public_key":"pk1","allowed_ips":["10.0.0.2/32"]}]}]}""";
        var candidate =
            """{"endpoints":[{"type":"wireguard","tag":"wg","private_key":"k","peers":[{"public_key":"pk2","allowed_ips":["10.0.0.3/32"]}]}]}""";
        Assert.True(SingBoxRuntimeDiff.IsRuntimeOnlyChange(Config(applied), Config(candidate)));
    }

    [Fact]
    public void NonUserChange_IsFullRestart() {
        var applied = """{"inbounds":[{"type":"hysteria2","tag":"hy2","listen_port":4443,"users":[]}]}""";
        var candidate = """{"inbounds":[{"type":"hysteria2","tag":"hy2","listen_port":5555,"users":[]}]}""";
        Assert.False(SingBoxRuntimeDiff.IsRuntimeOnlyChange(Config(applied), Config(candidate)));
    }

    [Fact]
    public void RouteRuleOrderAndSniffChanges_RequireRuntimeApplyOnly() {
        var applied =
            Config(
                """{"outbounds":[{"type":"direct","tag":"router-local"}],"route":{"rules":[{"inbound":["router-relay-in"],"action":"route","outbound":"router-local"}],"rule_set":[],"final":"router-block"}}""");
        var candidate =
            Config(
                """{"outbounds":[{"type":"direct","tag":"router-local"}],"route":{"rules":[{"inbound":["router-relay-in"],"action":"route","outbound":"router-local"},{"action":"sniff"},{"domain":["new.test"],"action":"route","outbound":"router-rule-new"}],"rule_set":[],"final":"router-block"}}""");
        Assert.True(SingBoxRuntimeDiff.IsRuntimeOnlyChange(applied, candidate));
    }

    [Fact]
    public void SocksUsersOnlyChange_IsRuntimeChange() {
        var applied = Config(
            """{"inbounds":[{"type":"socks","tag":"router-relay-in","listen":"100.64.0.1","listen_port":18080,"users":[{"username":"a","password":"p"}]},{"type":"socks","tag":"router-probe-in","listen":"127.0.0.1","listen_port":19091,"users":[{"username":"router-probe-sentinel","password":"secret"}]}]}""");
        var candidate = Config(
            """{"inbounds":[{"type":"socks","tag":"router-relay-in","listen":"100.64.0.1","listen_port":18080,"users":[{"username":"b","password":"p2"}]},{"type":"socks","tag":"router-probe-in","listen":"127.0.0.1","listen_port":19091,"users":[{"username":"router-probe-sentinel","password":"secret"},{"username":"router-exit-new","password":"secret"}]}]}""");

        Assert.True(SingBoxRuntimeDiff.IsRuntimeOnlyChange(applied, candidate));
    }

    [Fact]
    public async Task SocksUserAndListenPortChange_DoesNotCallRuntimeUserApi() {
        var applied = Config(
            """{"inbounds":[{"type":"socks","tag":"router-relay-in","listen_port":18080,"users":[{"username":"a","password":"p"}]}]}""");
        var candidate = Config(
            """{"inbounds":[{"type":"socks","tag":"router-relay-in","listen_port":18081,"users":[{"username":"b","password":"p2"}]}]}""");
        var calls = 0;

        var runtimeOnly = await SingBoxRuntimeDiff.ApplyRuntimeInboundChangesAsync(candidate.Inbounds,
            applied.Inbounds, (_, _, _) => {
                calls++;
                return Task.CompletedTask;
            }, CancellationToken.None);

        Assert.False(runtimeOnly);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task SocksUsersOnlyChange_CallsRuntimeUserApi() {
        var applied = Config(
            """{"inbounds":[{"type":"socks","tag":"router-relay-in","listen_port":18080,"users":[{"username":"a","password":"p"}]}]}""");
        var candidate = Config(
            """{"inbounds":[{"type":"socks","tag":"router-relay-in","listen_port":18080,"users":[{"username":"b","password":"p2"}]}]}""");
        var calls = 0;
        IReadOnlyList<RuntimeUserDto>? appliedUsers = null;

        var runtimeOnly = await SingBoxRuntimeDiff.ApplyRuntimeInboundChangesAsync(candidate.Inbounds,
            applied.Inbounds, (_, users, _) => {
                calls++;
                appliedUsers = users;
                return Task.CompletedTask;
            }, CancellationToken.None);

        Assert.True(runtimeOnly);
        Assert.Equal(1, calls);
        Assert.Equal("b", Assert.Single(appliedUsers!).Username);
    }

    [Fact]
    public void SocksListenPortOrNewInbound_RequiresRestart() {
        var applied = Config(
            """{"inbounds":[{"type":"socks","tag":"router-relay-in","listen_port":18080,"users":[]}]}""");
        var portChanged = Config(
            """{"inbounds":[{"type":"socks","tag":"router-relay-in","listen_port":18081,"users":[]}]}""");
        var inboundAdded = Config(
            """{"inbounds":[{"type":"socks","tag":"router-relay-in","listen_port":18080,"users":[]},{"type":"socks","tag":"router-probe-in","listen_port":19091,"users":[{"username":"router-probe-sentinel","password":"secret"}]}]}""");

        Assert.False(SingBoxRuntimeDiff.IsRuntimeOnlyChange(applied, portChanged));
        Assert.False(SingBoxRuntimeDiff.IsRuntimeOnlyChange(applied, inboundAdded));
    }

    [Fact]
    public void NonRouterOutboundAddition_StillRequiresRestart() {
        var applied = Config(
            """{"outbounds":[{"type":"direct","tag":"router-local"}],"endpoints":[],"route":{"rules":[],"rule_set":[],"final":"router-block"}}""");
        var candidate = Config(
            """{"outbounds":[{"type":"direct","tag":"router-local"},{"type":"direct","tag":"other-exit"}],"endpoints":[],"route":{"rules":[],"rule_set":[],"final":"router-block"}}""");

        Assert.False(SingBoxRuntimeDiff.IsRuntimeOnlyChange(applied, candidate));
    }

    [Fact]
    public void RouterExitAdditionRemovalAndParameterChanges_AreRuntimeChanges() {
        var baseline = Config(
            """{"outbounds":[{"type":"direct","tag":"router-local"}],"endpoints":[],"route":{"rules":[],"rule_set":[],"final":"router-block"}}""");
        var withExit = Config(
            """{"outbounds":[{"type":"direct","tag":"router-local"},{"type":"direct","tag":"router-exit-new","routing_mark":123}],"endpoints":[],"route":{"rules":[],"rule_set":[],"final":"router-block"}}""");
        var changedExit = Config(
            """{"outbounds":[{"type":"direct","tag":"router-local"},{"type":"direct","tag":"router-exit-new","routing_mark":456}],"endpoints":[],"route":{"rules":[],"rule_set":[],"final":"router-block"}}""");
        var withEndpoint = Config(
            """{"outbounds":[{"type":"direct","tag":"router-local"}],"endpoints":[{"type":"wireguard","tag":"router-exit-wg","system":false,"address":["172.16.0.2/32"],"private_key":"k","peers":[]}],"route":{"rules":[],"rule_set":[],"final":"router-block"}}""");

        Assert.True(SingBoxRuntimeDiff.IsRuntimeOnlyChange(baseline, withExit));
        Assert.True(SingBoxRuntimeDiff.IsRuntimeOnlyChange(withExit, baseline));
        Assert.True(SingBoxRuntimeDiff.IsRuntimeOnlyChange(withExit, changedExit));
        Assert.True(SingBoxRuntimeDiff.IsRuntimeOnlyChange(baseline, withEndpoint));
        Assert.True(SingBoxRuntimeDiff.IsRuntimeOnlyChange(withEndpoint, baseline));
    }

    [Fact]
    public void TagChange_IsFullRestart() {
        var applied = """{"inbounds":[{"type":"hysteria2","tag":"a","users":[{"name":"x","password":"p"}]}]}""";
        var candidate = """{"inbounds":[{"type":"hysteria2","tag":"b","users":[{"name":"x","password":"p"}]}]}""";
        Assert.False(SingBoxRuntimeDiff.IsRuntimeOnlyChange(Config(applied), Config(candidate)));
    }
}