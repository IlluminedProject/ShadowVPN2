namespace ShadowVPN2.Contracts.Routing;

public enum RouterRuleSetSourceSyncState {
    Idle,
    Pending,
    Syncing,
    Synced,
    Failed
}