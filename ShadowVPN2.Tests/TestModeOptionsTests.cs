using ShadowVPN2.Infrastructure.Configurations;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class TestModeOptionsTests {
    [Fact]
    public void Disabled_test_mode_is_valid_in_any_environment() {
        var options = new TestModeOptions();

        Assert.True(options.IsValidFor("Production"));
        Assert.False(options.IsEnabled);
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public void Enabled_test_mode_requires_testing_environment(string environmentName) {
        var options = ValidOptions();

        Assert.False(options.IsValidFor(environmentName));
    }

    [Fact]
    public void Enabled_test_mode_requires_long_token_and_valid_setup_values() {
        var options = ValidOptions();
        Assert.True(options.IsValidFor("Testing"));

        options.AdminToken = "short";
        Assert.False(options.IsValidFor("Testing"));

        options = ValidOptions();
        options.NodeName = " ";
        Assert.False(options.IsValidFor("Testing"));

        options = ValidOptions();
        options.NodeDomain = "https://example.test";
        Assert.False(options.IsValidFor("Testing"));
    }

    [Fact]
    public void Default_test_password_is_derived_from_admin_token() {
        var options = ValidOptions();

        Assert.Equal($"T{options.AdminToken}a1!", options.EffectiveAdminPassword);
    }

    private static TestModeOptions ValidOptions() {
        return new TestModeOptions {
            AdminToken = new string('x', 32)
        };
    }
}