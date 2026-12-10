using ShadowVPN2.Contracts.Networking;

namespace ShadowVPN2.Infrastructure.Configurations;

public sealed class TestModeOptions {
    public string AdminToken { get; set; } = string.Empty;
    public string NodeName { get; set; } = "test-node";
    public string? NodeDomain { get; set; }
    public string AdminEmail { get; set; } = "admin@test.local";
    public string? AdminPassword { get; set; }

    public bool IsEnabled {
        get => !string.IsNullOrWhiteSpace(AdminToken);
    }

    public string EffectiveAdminPassword {
        get => AdminPassword ?? $"T{AdminToken}a1!";
    }

    public bool IsValidFor(string environmentName) {
        if (!IsEnabled)
            return true;

        if (!string.Equals(environmentName, "Testing", StringComparison.OrdinalIgnoreCase)
            || AdminToken.Length < 32
            || string.IsNullOrWhiteSpace(NodeName)
            || NodeName.Length > 64
            || string.IsNullOrWhiteSpace(AdminEmail)
            || (AdminPassword is not null && string.IsNullOrWhiteSpace(AdminPassword)))
            return false;

        try {
            HostName.ParseOptional(NodeDomain);
            return true;
        }
        catch (ArgumentException) {
            return false;
        }
    }
}