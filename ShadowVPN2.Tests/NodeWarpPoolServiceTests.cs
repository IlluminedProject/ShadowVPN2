using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Entities.Routing;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class NodeWarpPoolServiceTests {
    [Fact]
    public void Used_targets_include_group_default_and_backup_group_routes() {
        var localNodeId = Guid.NewGuid();
        var primary = new RouterExit { Id = Guid.NewGuid(), Target = LocalWarpExitTarget.CreateDefault() };
        var backup = new RouterExit { Id = Guid.NewGuid(), Target = LocalWarpExitTarget.CreateDefault() };
        var primaryGroup = new RouterGroup { Id = Guid.NewGuid(), ExitIds = [primary.Id] };
        var backupGroup = new RouterGroup { Id = Guid.NewGuid(), ExitIds = [backup.Id] };
        var router = new RouterConfiguration {
            Enabled = true, Exits = [primary, backup], Groups = [primaryGroup, backupGroup],
            DefaultRoute = new RouterRoute {
                Kind = RouterRouteKind.Group, TargetId = primaryGroup.Id,
                FailureAction = RouterFailureAction.BackupGroup, BackupGroupId = backupGroup.Id
            }
        };

        var used = NodeWarpPoolService.GetUsedLocalWarpExitIds(router, localNodeId);

        Assert.Contains(primary.Id, used);
        Assert.Contains(backup.Id, used);
    }

    [Fact]
    public void Manual_scan_activates_saved_WARP_exit_even_when_route_does_not_use_it() {
        var target = LocalWarpExitTarget.CreateDefault();
        Assert.True(NodeWarpPoolService.ShouldActivate(true, target, false, true, false));
        Assert.False(NodeWarpPoolService.ShouldActivate(true, target, true, true, false));
        Assert.False(NodeWarpPoolService.ShouldActivate(false, target, false, true, false));
        Assert.False(NodeWarpPoolService.ShouldActivate(true, null, false, true, false));
    }

    [Fact]
    public void Node_settings_validator_rejects_invalid_override_values() {
        var result = new NodeWarpSettingsValidator().Validate(new NodeWarpSettings {
            PoolSize = -1, ReserveSize = 9, Protocols = [(WarpScanProtocol)99],
            IngressFilter = new WarpLocationFilter { Mode = WarpLocationFilterMode.AllowOnly, Codes = ["X"] },
            BindInterface = " "
        });

        Assert.False(result.IsValid);
    }

    [Fact]
    public void SelectPool_priority_uses_first_protocol_and_unique_accounts() {
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        var rows = new List<(Guid AccountId, WarpScanProtocol Protocol, WarpScanEndpoint Endpoint,
            WarpAmneziaWgOptions? Awg, string? Sni)> {
            (first, WarpScanProtocol.WireGuard, new WarpScanEndpoint("192.0.2.1", 2408, "DE", "FRA", 0, 10, false),
                null, null),
            (first, WarpScanProtocol.WireGuard, new WarpScanEndpoint("192.0.2.2", 2408, "DE", "FRA", 1, 20, false),
                null, null),
            (second, WarpScanProtocol.Masque, new WarpScanEndpoint("192.0.2.3", 443, "FI", "HEL", 0, 5, false), null,
                "warp.example")
        };

        var result = NodeWarpPoolService.SelectPool(rows, WarpPoolSelectionMode.Priority, 2);

        Assert.Single(result);
        Assert.Equal(WarpScanProtocol.WireGuard, result[0].Protocol);
        Assert.Equal(first, result[0].AccountId);
    }

    [Fact]
    public void SelectPool_priority_preserves_protocol_order_and_hybrid_round_robins_distinct_endpoints() {
        var wg = Guid.NewGuid();
        var masque = Guid.NewGuid();
        var rows = new List<(Guid AccountId, WarpScanProtocol Protocol, WarpScanEndpoint Endpoint,
            WarpAmneziaWgOptions? Awg, string? Sni)> {
            (wg, WarpScanProtocol.WireGuard, new WarpScanEndpoint("192.0.2.1", 2408, "DE", "FRA", 1, 20, false), null,
                null),
            (wg, WarpScanProtocol.WireGuard, new WarpScanEndpoint("192.0.2.2", 2408, "DE", "FRA", 0, 10, false), null,
                null),
            (masque, WarpScanProtocol.Masque, new WarpScanEndpoint("192.0.2.3", 443, "FI", "HEL", 0, 5, false), null,
                "warp.example")
        };

        var priority = NodeWarpPoolService.SelectPool(rows, WarpPoolSelectionMode.Priority, 1);
        var hybrid = NodeWarpPoolService.SelectPool(rows, WarpPoolSelectionMode.Hybrid, 2);

        Assert.Equal(["192.0.2.1"], priority.Select(slot => slot.EndpointAddress));
        Assert.Equal(new[] { WarpScanProtocol.WireGuard, WarpScanProtocol.Masque },
            hybrid.Select(slot => slot.Protocol));
        Assert.Equal(2, hybrid.Select(slot => slot.AccountId).Distinct().Count());
    }

    [Fact]
    public void SelectPool_hybrid_distributes_protocols_and_never_reuses_account() {
        var wireGuardAccount = Guid.NewGuid();
        var masqueAccount = Guid.NewGuid();
        var rows = new List<(Guid AccountId, WarpScanProtocol Protocol, WarpScanEndpoint Endpoint,
            WarpAmneziaWgOptions? Awg, string? Sni)> {
            (wireGuardAccount, WarpScanProtocol.AmneziaWg,
                new WarpScanEndpoint("192.0.2.1", 2408, "DE", "FRA", 0, 10, false), new WarpAmneziaWgOptions(), null),
            (masqueAccount, WarpScanProtocol.Masque, new WarpScanEndpoint("192.0.2.2", 443, "FI", "HEL", 0, 20, false),
                null, "warp.example")
        };

        var result = NodeWarpPoolService.SelectPool(rows, WarpPoolSelectionMode.Hybrid, 2);

        Assert.Equal(2, result.Count);
        Assert.Equal(new[] { wireGuardAccount, masqueAccount }, result.Select(slot => slot.AccountId));
        Assert.Equal(new[] { WarpScanProtocol.AmneziaWg, WarpScanProtocol.Masque },
            result.Select(slot => slot.Protocol));
    }
}