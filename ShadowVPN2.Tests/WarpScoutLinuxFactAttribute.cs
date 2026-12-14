using Xunit;

namespace ShadowVPN2.Tests;

internal sealed class WarpScoutLinuxFactAttribute : FactAttribute {
    public WarpScoutLinuxFactAttribute() {
        if (!OperatingSystem.IsLinux())
            Skip = "Uses Linux subprocess signals and file permissions.";
    }
}