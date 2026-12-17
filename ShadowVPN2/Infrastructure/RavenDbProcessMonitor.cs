using ShadowVPN2.Infrastructure.RavenDb.RavenEmbedded;

namespace ShadowVPN2.Infrastructure;

internal sealed class RavenDbProcessMonitor(
    IHostApplicationLifetime applicationLifetime,
    ILogger<RavenDbProcessMonitor> logger) {
    private int _exitObservedBeforeMonitoring;
    private int _monitoringEnabled;

    public void OnServerProcessExited(object? sender, ServerProcessExitedEventArgs e) {
        if (Volatile.Read(ref _monitoringEnabled) == 0) {
            Interlocked.Exchange(ref _exitObservedBeforeMonitoring, 1);
            return;
        }

        HandleUnexpectedExit();
    }

    public void MarkStartupComplete() {
        Volatile.Write(ref _monitoringEnabled, 1);
        if (Interlocked.Exchange(ref _exitObservedBeforeMonitoring, 0) != 0)
            HandleUnexpectedExit();
    }

    private void HandleUnexpectedExit() {
        if (applicationLifetime.ApplicationStopping.IsCancellationRequested)
            return;

        logger.LogCritical("RavenDB server exited unexpectedly; stopping application for container restart");
        Environment.ExitCode = 1;
        applicationLifetime.StopApplication();
    }
}