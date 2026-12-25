namespace ShadowVPN2.Infrastructure.RavenDb.Configurations;

public sealed class RavenDbOptions {
    public string ServerDirectory { get; set; } = string.Empty;
    public bool ApplyRouterPolicyMigration { get; set; }
}