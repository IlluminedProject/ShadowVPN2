namespace ShadowVPN2.Data.SingBox;

internal static class MeshRestartNotification {
    private static Action? handlers;

    public static event Action Ready {
        add => handlers += value;
        remove => handlers -= value;
    }

    public static void Notify() {
        handlers?.Invoke();
    }
}