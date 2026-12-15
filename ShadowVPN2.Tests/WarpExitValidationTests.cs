using AwesomeAssertions;
using FluentValidation.Results;
using ShadowVPN2.Contracts.Routing;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class WarpExitValidationTests {
    [Fact]
    public void Accepts_valid_LocalWarp_exit_and_normalizes_location_codes() {
        var target = new LocalWarpExitTarget {
            Protocols = [WarpScanProtocol.AmneziaWg, WarpScanProtocol.Masque],
            SelectionMode = WarpPoolSelectionMode.Hybrid,
            PoolSize = 8,
            ReserveSize = 4,
            BalanceMode = WarpLoadBalanceMode.LowestLatency,
            IngressFilter = new WarpLocationFilter {
                Mode = WarpLocationFilterMode.AllowOnly,
                Codes = [" fra ", "hel"]
            },
            EgressFilter = new WarpLocationFilter {
                Mode = WarpLocationFilterMode.Exclude,
                Codes = [" ru ", "nl"]
            }
        };

        Validate(target).Errors.Should().BeEmpty();
        target.IngressFilter.Codes.Should().Equal("FRA", "HEL");
        target.EgressFilter.Codes.Should().Equal("RU", "NL");
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(17, 0)]
    [InlineData(1, -1)]
    [InlineData(1, 9)]
    [InlineData(16, 1)]
    public void Rejects_invalid_LocalWarp_pool_sizes(int poolSize, int reserveSize) {
        var target = new LocalWarpExitTarget { PoolSize = poolSize, ReserveSize = reserveSize };

        Validate(target).IsValid.Should().BeFalse();
    }

    [Fact]
    public void Rejects_empty_duplicate_and_unknown_LocalWarp_protocols() {
        var empty = new LocalWarpExitTarget { Protocols = [] };
        var duplicate = new LocalWarpExitTarget {
            Protocols = [WarpScanProtocol.WireGuard, WarpScanProtocol.WireGuard]
        };
        var unknown = new LocalWarpExitTarget { Protocols = [(WarpScanProtocol)99] };

        Validate(empty).Errors.Should().Contain(error => error.PropertyName == "Router.Exits[0].Target.Protocols");
        Validate(duplicate).Errors.Should().Contain(error => error.PropertyName == "Router.Exits[0].Target.Protocols");
        Validate(unknown).Errors.Should().Contain(error => error.PropertyName == "Router.Exits[0].Target.Protocols");
    }

    [Fact]
    public void Rejects_codes_for_Any_location_filter() {
        var target = new LocalWarpExitTarget {
            IngressFilter = new WarpLocationFilter { Mode = WarpLocationFilterMode.Any, Codes = ["fra"] }
        };

        Validate(target).Errors.Should()
            .Contain(error => error.PropertyName == "Router.Exits[0].Target.IngressFilter.Codes");
        target.IngressFilter.Codes.Should().Equal("FRA");
    }

    [Theory]
    [InlineData(WarpLocationFilterMode.AllowOnly)]
    [InlineData(WarpLocationFilterMode.Exclude)]
    public void Rejects_empty_codes_for_restrictive_location_filters(WarpLocationFilterMode mode) {
        var target = new LocalWarpExitTarget {
            EgressFilter = new WarpLocationFilter { Mode = mode, Codes = [] }
        };

        Validate(target).Errors.Should()
            .Contain(error => error.PropertyName == "Router.Exits[0].Target.EgressFilter.Codes");
    }

    [Theory]
    [InlineData("A")]
    [InlineData("ABCDEF")]
    [InlineData("D3")]
    [InlineData("R-U")]
    [InlineData("ЖЖ")]
    public void Rejects_invalid_location_codes(string code) {
        var target = new LocalWarpExitTarget {
            IngressFilter = new WarpLocationFilter { Mode = WarpLocationFilterMode.AllowOnly, Codes = [code] }
        };

        Validate(target).Errors.Should()
            .Contain(error => error.PropertyName == "Router.Exits[0].Target.IngressFilter.Codes");
    }

    [Fact]
    public void LocalWarp_defaults_are_valid() {
        var target = LocalWarpExitTarget.CreateDefault();

        Validate(target).Errors.Should().BeEmpty();
        target.Protocols.Should().Equal(WarpScanProtocol.WireGuard, WarpScanProtocol.AmneziaWg,
            WarpScanProtocol.Masque, WarpScanProtocol.MasqueH2);
        target.SelectionMode.Should().Be(WarpPoolSelectionMode.Priority);
        target.PoolSize.Should().Be(3);
        target.ReserveSize.Should().Be(2);
        target.BalanceMode.Should().Be(WarpLoadBalanceMode.Sticky);
        target.IngressFilter.Mode.Should().Be(WarpLocationFilterMode.Any);
        target.EgressFilter.Mode.Should().Be(WarpLocationFilterMode.Any);
    }

    private static ValidationResult Validate(LocalWarpExitTarget target) {
        return new RouterSettingsValidator().Validate(new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Exits = [new RouterExit { Name = "Local WARP", Target = target }]
            }
        });
    }
}