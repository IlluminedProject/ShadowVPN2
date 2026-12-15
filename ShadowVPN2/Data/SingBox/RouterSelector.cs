namespace ShadowVPN2.Data.SingBox;

public sealed class RouterSelector {
    private readonly int failuresToDown;
    private readonly int successesToUp;
    private readonly int switchToleranceMilliseconds;
    private int failures;
    private int successes;

    public RouterSelector(int switchToleranceMilliseconds, int failuresToDown = 2, int successesToUp = 2) {
        this.switchToleranceMilliseconds = switchToleranceMilliseconds;
        this.failuresToDown = failuresToDown;
        this.successesToUp = successesToUp;
    }

    public bool IsHealthy { get; private set; } = true;
    public int? DelayMilliseconds { get; private set; }

    public void ReportFailure() {
        failures++;
        successes = 0;
        if (failures >= failuresToDown) {
            IsHealthy = false;
            DelayMilliseconds = null;
        }
    }

    public void ReportSuccess(int delayMilliseconds) {
        failures = 0;
        successes++;
        DelayMilliseconds = delayMilliseconds;
        if (successes >= successesToUp) IsHealthy = true;
    }

    public string? Choose(IReadOnlyList<(string Tag, int Delay)> candidates, string? current) {
        return Choose(candidates, current, switchToleranceMilliseconds);
    }

    internal static string? Choose(IReadOnlyList<(string Tag, int Delay)> candidates, string? current,
        int switchToleranceMilliseconds) {
        var fastest = candidates.OrderBy(candidate => candidate.Delay).FirstOrDefault();
        if (fastest.Tag == null) return null;
        var active = candidates.FirstOrDefault(candidate => candidate.Tag == current);
        if (active.Tag != null && active.Delay - fastest.Delay < switchToleranceMilliseconds) return active.Tag;
        return fastest.Tag;
    }
}