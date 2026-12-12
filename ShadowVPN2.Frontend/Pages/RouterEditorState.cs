namespace ShadowVPN2.Frontend.Pages;

public sealed class RouterEditorState {
    public bool IsDirty { get; private set; }

    public void MarkDirty() {
        IsDirty = true;
    }

    public void MarkClean() {
        IsDirty = false;
    }
}