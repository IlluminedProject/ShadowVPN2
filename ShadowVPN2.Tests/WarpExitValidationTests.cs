using AwesomeAssertions;
using FluentValidation.Results;
using ShadowVPN2.Contracts.Routing;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class WarpExitValidationTests {
    [Theory]
    [InlineData(WarpMasqueHttpVersion.H3, null, 1)]
    [InlineData(WarpMasqueHttpVersion.H2, 1280, 65535)]
    [InlineData(WarpMasqueHttpVersion.Auto, 1500, 443)]
    public void Accepts_valid_WARP_exits_and_same_node_detour_chain(WarpMasqueHttpVersion httpVersion, int? mtu,
        int port) {
        var nodeId = Guid.NewGuid();
        var direct = Exit(new LocalDirectExitTarget());
        var masque = Exit(new WarpMasqueExitTarget {
            NodeId = nodeId, AccountId = Guid.NewGuid(), EndpointAddress = "warp.example", EndpointPort = port,
            Mtu = mtu, HttpVersion = httpVersion, ServerName = "sni.example", DetourExitId = direct.Id
        });
        var wireGuard = Exit(new WarpWireGuardExitTarget {
            NodeId = nodeId, AccountId = Guid.NewGuid(), EndpointAddress = "192.0.2.1", EndpointPort = port,
            Mtu = mtu, Reserved = [1, 2, 3], DetourExitId = masque.Id,
            AmneziaWg = new WarpAmneziaWgOptions { Jmin = 16, Jmax = 16, H1 = "0", H2 = "20-30", H4 = "4294967295" }
        });

        Validate(wireGuard, masque, direct).Errors.Should().BeEmpty();
    }

    [Fact]
    public void Accepts_a_same_node_node_exit_as_detour() {
        var node = new NodeExitTarget { NodeId = Guid.NewGuid() };
        var detour = Exit(node);
        var masque = Masque();
        masque.NodeId = node.NodeId;
        masque.DetourExitId = detour.Id;

        Validate(Exit(masque), detour).Errors.Should().BeEmpty();
    }

    [Theory]
    [InlineData(0, 1279)]
    [InlineData(65536, 1501)]
    public void Rejects_missing_WARP_fields_and_out_of_range_ports_and_MTU(int port, int mtu) {
        var wireGuard = Exit(new WarpWireGuardExitTarget { EndpointAddress = " ", EndpointPort = port, Mtu = mtu });
        var masque = Exit(new WarpMasqueExitTarget { EndpointPort = port, Mtu = mtu });

        Validate(wireGuard, masque).Errors.Select(error => error.PropertyName).Should().BeEquivalentTo(
            "Router.Exits[0].Target.NodeId", "Router.Exits[0].Target.AccountId",
            "Router.Exits[0].Target.EndpointAddress",
            "Router.Exits[0].Target.EndpointPort", "Router.Exits[0].Target.Mtu", "Router.Exits[1].Target.NodeId",
            "Router.Exits[1].Target.AccountId", "Router.Exits[1].Target.EndpointAddress",
            "Router.Exits[1].Target.EndpointPort", "Router.Exits[1].Target.Mtu");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(4)]
    public void Rejects_WireGuard_reserved_overrides_other_than_three_bytes(int length) {
        var target = WireGuard();
        target.Reserved = new byte[length];

        Validate(Exit(target)).Errors.Should().ContainSingle()
            .Which.PropertyName.Should().Be("Router.Exits[0].Target.Reserved");
    }

    [Fact]
    public void Rejects_reversed_AWG_junk_packet_sizes_invalid_header_ranges_and_out_of_range_padding() {
        var target = WireGuard();
        target.AmneziaWg = new WarpAmneziaWgOptions {
            Jmin = 30, Jmax = 20, S1 = -1, S4 = 65536,
            H1 = "20-10", H2 = "10-", H3 = "4294967296", H4 = "one"
        };

        Validate(Exit(target)).Errors.Select(error => error.PropertyName).Should().BeEquivalentTo(
            "Router.Exits[0].Target.AmneziaWg.Jmax", "Router.Exits[0].Target.AmneziaWg.S1",
            "Router.Exits[0].Target.AmneziaWg.S4", "Router.Exits[0].Target.AmneziaWg.H1",
            "Router.Exits[0].Target.AmneziaWg.H2", "Router.Exits[0].Target.AmneziaWg.H3",
            "Router.Exits[0].Target.AmneziaWg.H4");
    }

    [Fact]
    public void Rejects_overlapping_AWG_header_ranges_and_accepts_blank_headers() {
        var target = WireGuard();
        target.AmneziaWg = new WarpAmneziaWgOptions { H1 = "10-20", H2 = "20-30" };
        Validate(Exit(target)).Errors.Select(error => error.PropertyName).Should().BeEquivalentTo(
            "Router.Exits[0].Target.AmneziaWg.H1", "Router.Exits[0].Target.AmneziaWg.H2");

        target.AmneziaWg.H1 = "";
        target.AmneziaWg.H2 = " \t ";
        Validate(Exit(target)).IsValid.Should().BeTrue();
    }

    [Fact]
    public void Rejects_unknown_MASQUE_HTTP_version() {
        var target = Masque();
        target.HttpVersion = (WarpMasqueHttpVersion)99;

        Validate(Exit(target)).Errors.Should().ContainSingle()
            .Which.PropertyName.Should().Be("Router.Exits[0].Target.HttpVersion");
    }

    [Fact]
    public void Rejects_missing_detour_and_self_reference() {
        var wireGuard = WireGuard();
        var masque = Masque();
        var masqueExit = Exit(masque);
        wireGuard.DetourExitId = Guid.NewGuid();
        masque.DetourExitId = masqueExit.Id;

        var errors = Validate(Exit(wireGuard), masqueExit).Errors;

        errors.Should().ContainSingle(error => error.PropertyName == "Router.Exits[0].Target.DetourExitId" &&
                                               error.ErrorMessage.Contains("must exist"));
        errors.Should().ContainSingle(error => error.PropertyName == "Router.Exits[1].Target.DetourExitId" &&
                                               error.ErrorMessage.Contains("itself"));
    }

    [Fact]
    public void Rejects_detours_owned_by_another_node() {
        var wireGuard = WireGuard();
        var masque = Masque();
        var masqueExit = Exit(masque);
        var nodeExit = Exit(new NodeExitTarget { NodeId = Guid.NewGuid() });
        wireGuard.DetourExitId = masqueExit.Id;
        masque.DetourExitId = nodeExit.Id;

        Validate(Exit(wireGuard), masqueExit, nodeExit).Errors.Select(error => error.PropertyName).Should()
            .BeEquivalentTo("Router.Exits[0].Target.DetourExitId", "Router.Exits[1].Target.DetourExitId");
    }

    [Fact]
    public void Rejects_a_cycle_in_a_detour_chain_with_WireGuard_and_MASQUE() {
        var entry = WireGuard();
        var wireGuard = WireGuard();
        var masque = Masque();
        var wireGuardExit = Exit(wireGuard);
        var masqueExit = Exit(masque);
        entry.NodeId = wireGuard.NodeId;
        masque.NodeId = wireGuard.NodeId;
        entry.DetourExitId = wireGuardExit.Id;
        wireGuard.DetourExitId = masqueExit.Id;
        masque.DetourExitId = wireGuardExit.Id;

        Validate(Exit(entry), wireGuardExit, masqueExit).Errors.Should().ContainSingle()
            .Which.ErrorMessage.Should().Contain("cycle");
    }

    private static ValidationResult Validate(params RouterExit[] exits) {
        return new RouterSettingsValidator().Validate(new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Exits = [.. exits]
            }
        });
    }

    private static RouterExit Exit(RouterExitTarget target) {
        return new RouterExit { Name = "WARP detour test", Target = target };
    }

    private static WarpWireGuardExitTarget WireGuard() {
        return new WarpWireGuardExitTarget {
            NodeId = Guid.NewGuid(), AccountId = Guid.NewGuid(), EndpointAddress = "192.0.2.1", EndpointPort = 2408
        };
    }

    private static WarpMasqueExitTarget Masque() {
        return new WarpMasqueExitTarget {
            NodeId = Guid.NewGuid(), AccountId = Guid.NewGuid(), EndpointAddress = "warp.example", EndpointPort = 443
        };
    }
}