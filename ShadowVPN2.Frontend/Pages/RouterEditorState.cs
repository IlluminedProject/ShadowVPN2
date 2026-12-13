using System.Text.Json;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Frontend.Pages;

public sealed class RouterEditorState {
    private RouterSettingsDto? _snapshot;

    public bool IsDirty { get; private set; }

    public void MarkDirty() {
        IsDirty = true;
    }

    public void MarkClean(RouterSettingsDto router) {
        _snapshot = Clone(router);
        IsDirty = false;
    }

    public RouterSettingsDto Reset() {
        var router = Clone(_snapshot ?? new RouterSettingsDto());
        IsDirty = false;
        return router;
    }

    private static RouterSettingsDto Clone(RouterSettingsDto router) {
        return JsonSerializer.Deserialize<RouterSettingsDto>(JsonSerializer.Serialize(router))!;
    }
}