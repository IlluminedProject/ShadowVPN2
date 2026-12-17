using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using ShadowVPN2.Infrastructure;
using ShadowVPN2.Infrastructure.RavenDb.RavenEmbedded;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RavenDbProcessMonitorTests {
    [Fact]
    public void UnexpectedExitAfterStartupStopsApplicationWithFailureExitCode() {
        var previousExitCode = Environment.ExitCode;
        try {
            Environment.ExitCode = 0;
            var lifetime = new TestHostApplicationLifetime();
            var monitor = new RavenDbProcessMonitor(lifetime, NullLogger<RavenDbProcessMonitor>.Instance);
            monitor.MarkStartupComplete();

            monitor.OnServerProcessExited(this, new ServerProcessExitedEventArgs());

            Assert.True(lifetime.ApplicationStopping.IsCancellationRequested);
            Assert.Equal(1, Environment.ExitCode);
        }
        finally {
            Environment.ExitCode = previousExitCode;
        }
    }

    [Fact]
    public void ExitDuringIntentionalShutdownDoesNotChangeExitCode() {
        var previousExitCode = Environment.ExitCode;
        try {
            Environment.ExitCode = 0;
            var lifetime = new TestHostApplicationLifetime();
            var monitor = new RavenDbProcessMonitor(lifetime, NullLogger<RavenDbProcessMonitor>.Instance);
            monitor.MarkStartupComplete();
            lifetime.StopApplication();

            monitor.OnServerProcessExited(this, new ServerProcessExitedEventArgs());

            Assert.Equal(0, Environment.ExitCode);
        }
        finally {
            Environment.ExitCode = previousExitCode;
        }
    }

    [Fact]
    public void ExitObservedDuringStartupStopsApplicationOnceStartupCompletes() {
        var previousExitCode = Environment.ExitCode;
        try {
            Environment.ExitCode = 0;
            var lifetime = new TestHostApplicationLifetime();
            var monitor = new RavenDbProcessMonitor(lifetime, NullLogger<RavenDbProcessMonitor>.Instance);

            monitor.OnServerProcessExited(this, new ServerProcessExitedEventArgs());
            Assert.False(lifetime.ApplicationStopping.IsCancellationRequested);

            monitor.MarkStartupComplete();

            Assert.True(lifetime.ApplicationStopping.IsCancellationRequested);
            Assert.Equal(1, Environment.ExitCode);
        }
        finally {
            Environment.ExitCode = previousExitCode;
        }
    }

    private sealed class TestHostApplicationLifetime : IHostApplicationLifetime {
        private readonly CancellationTokenSource _started = new();
        private readonly CancellationTokenSource _stopped = new();
        private readonly CancellationTokenSource _stopping = new();

        public CancellationToken ApplicationStarted {
            get => _started.Token;
        }

        public CancellationToken ApplicationStopping {
            get => _stopping.Token;
        }

        public CancellationToken ApplicationStopped {
            get => _stopped.Token;
        }

        public void StopApplication() {
            _stopping.Cancel();
        }
    }
}