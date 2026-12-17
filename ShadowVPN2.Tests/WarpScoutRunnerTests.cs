using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.WarpScout;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class WarpScoutRunnerTests : IDisposable {
    private readonly RecordingLogger _logger = new();
    private readonly DirectoryInfo _testDirectory = Directory.CreateTempSubdirectory("warp-scout-test-");
    private readonly CancellationTokenSource _timeout = new(TimeSpan.FromSeconds(10));

    public void Dispose() {
        _timeout.Dispose();
        _testDirectory.Delete(true);
    }

    [WarpScoutLinuxFact]
    public async Task Scan_uses_private_account_file_and_removes_workspace_after_draining_output() {
        var runner = await CreateRunnerAsync("""
                                             [ "$1" = scan ] || exit 30
                                             shift
                                             while [ "$#" -ne 0 ]; do
                                                 case "$1" in
                                                     -account) account=$2; shift ;;
                                                     -proto) proto=$2; shift ;;
                                                     -jt) jobs=$2; shift ;;
                                                     -interface) iface=$2; shift ;;
                                                     -stream-json) json=1 ;;
                                                     -tun-ping) ping=1 ;;
                                                     -no-report) no_report=1 ;;
                                                     -plain) plain=1 ;;
                                                     *) exit 31 ;;
                                                 esac
                                                 shift
                                             done
                                             printf '%s' "$PWD" > "$suite/workspace"
                                             [ "$proto/$jobs/$iface/$json/$ping/$no_report/$plain" = wg/3/test0/1/1/1/1 ] || exit 32
                                             [ "$(stat -c %a "$account")/$(stat -c %a "$PWD")" = 600/700 ] || exit 33
                                             grep -q 'wg-private-secret' "$account" && grep -q '"ipv6":"2001:db8::2"' "$account" || exit 34
                                             if grep -q 'registration-token-secret' "$account"; then exit 35; fi
                                             printf '%s\n' 'wg-private-secret' >&2
                                             head -c 1048577 /dev/zero | tr '\000' 'x'
                                             printf '\n'
                                             printf '%s\n' '{"event":"progress","phase":"tunnels","done":1,"total":2}'
                                             printf '%s\n' '{"event":"error","error":"wg-private-secret"}'
                                             printf '%s' '{"event":"done","result":{"version":1,"working":[{"ip":"198.51.100.2","port":2408,"measured":true,"loss_pct":10,"tun_ping_ms":20}],"torn":[]}}'
                                             """, 3);
        var events = new List<WarpScanEvent>();
        await runner.ScanAsync(new WarpScanRequest(Guid.NewGuid(), WarpScanProtocol.WireGuard,
                TunnelJobs: 20, Interface: "test0"), NewAccount(), new InlineProgress(events), _timeout.Token,
            Guid.NewGuid());

        Assert.Contains(events, evt => evt.Phase == "tunnels" && evt.Done == 1 && evt.Total == 2);
        Assert.Equal(new WarpScanEndpoint("198.51.100.2", 2408, null, null, 10, 20, false),
            Assert.Single(Assert.Single(events, evt => evt.FinalEndpoints is not null).FinalEndpoints!));
        Assert.DoesNotContain("wg-private-secret", JsonSerializer.Serialize(events));
        await AssertWorkspaceRemovedAsync();
    }

    [WarpScoutLinuxFact]
    public async Task Empty_done_scan_is_accepted_with_nonzero_exit() {
        var runner = await CreateRunnerAsync("""
                                             printf '%s' "$PWD" > "$suite/workspace"
                                             printf '%s\\n' '{"event":"done","result":{"version":1,"working":[],"torn":[{"ip":"198.51.100.7","port":2408}]}}'
                                             exit 1
                                             """);
        var events = new List<WarpScanEvent>();

        await runner.ScanAsync(new WarpScanRequest(Guid.NewGuid(), WarpScanProtocol.AmneziaWg), NewAccount(),
            new InlineProgress(events), _timeout.Token, Guid.NewGuid());

        var endpoint = Assert.Single(Assert.Single(events, item => item.FinalEndpoints is not null).FinalEndpoints!);
        Assert.Equal("198.51.100.7", endpoint.Ip);
        Assert.Equal(2408, endpoint.Port);
        Assert.True(endpoint.TornDown);
        await AssertWorkspaceRemovedAsync();
    }

    [WarpScoutLinuxFact]
    public async Task Nonzero_exit_is_reported_without_process_diagnostics_and_cleans_credentials() {
        var runner = await CreateRunnerAsync("""
                                             printf '%s' "$PWD" > "$suite/workspace"
                                             printf '%s\n' 'wg-private-secret' >&2
                                             printf '%s\n' 'registration-token-secret'
                                             exit 42
                                             """);
        var operationId = Guid.NewGuid();
        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() => runner.ScanAsync(
            new WarpScanRequest(Guid.NewGuid(), WarpScanProtocol.WireGuard), NewAccount(), new InlineProgress([]),
            _timeout.Token, operationId));

        Assert.Equal(HttpStatusCode.BadGateway, exception.StatusCode);
        Assert.Contains("42", exception.Message);
        Assert.DoesNotContain("wg-private-secret", exception.ToString());
        Assert.Contains(_logger.Messages, message => message.Contains(operationId.ToString()) &&
                                                     message.Contains("exited with code 42"));
        Assert.DoesNotContain(_logger.Messages, message => message.Contains("private-secret") ||
                                                           message.Contains("registration-token-secret") ||
                                                           message.Contains("account.json"));
        await AssertWorkspaceRemovedAsync();
    }

    [WarpScoutLinuxFact]
    public async Task Cancelling_find_junk_keeps_final_settings_emitted_on_sigint_and_cleans_credentials() {
        var runner = await CreateRunnerAsync("""
                                             [ "$1" = find-junk ] || exit 30
                                             trap 'printf "%s\n" "./warpscout scan -proto awg -jc 6 -jmin 31 -jmax 84 -i1 none"; exit 0' INT
                                             trap 'exit 71' TERM
                                             printf '%s' "$PWD" > "$suite/workspace"
                                             : > "$suite/ready"
                                             while :; do sleep .05; done
                                             """);
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(_timeout.Token);
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var watcher = new FileSystemWatcher(_testDirectory.FullName, "ready");
        watcher.Created += (_, _) => ready.TrySetResult();
        watcher.EnableRaisingEvents = true;
        var events = new List<WarpScanEvent>();
        var job = runner.FindJunkAsync(new WarpFindJunkRequest(Guid.NewGuid()), NewAccount(),
            new InlineProgress(events), cancel.Token, Guid.NewGuid());
        try {
            await ready.Task.WaitAsync(_timeout.Token);
        }
        finally {
            await cancel.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => job);
        }

        var settings = Assert.Single(events, evt => evt.BestAmneziaWg is not null).BestAmneziaWg!;
        Assert.Equal(31u, settings.Jmin);
        Assert.Equal(84u, settings.Jmax);
        Assert.Equal(string.Empty, settings.I1);
        await AssertWorkspaceRemovedAsync();
    }

    [WarpScoutLinuxFact]
    public async Task Find_sni_uses_plain_output_and_reports_the_selected_masque_transport() {
        var runner = await CreateRunnerAsync("""
                                             [ "$#" = 8 ] && [ "$1/$2/$3/$5/$6/$7/$8" = find-sni/-plain/-account/-proto/masque-h2/-jt/8 ] || exit 30
                                             printf '%s' "$PWD" > "$suite/workspace"
                                             grep -q '"masque":{' "$4" || exit 31
                                             printf '%s\n' './warpscout scan -proto masque-h2 -masque-sni www.microsoft.com'
                                             """);
        var events = new List<WarpScanEvent>();
        await runner.FindSniAsync(new WarpFindSniRequest(Guid.NewGuid(), WarpScanProtocol.MasqueH2),
            NewAccount(), new InlineProgress(events), _timeout.Token, Guid.NewGuid());

        Assert.Equal("www.microsoft.com", Assert.Single(events, evt => evt.BestServerName is not null).BestServerName);
        await AssertWorkspaceRemovedAsync();
    }

    [WarpScoutLinuxFact]
    public async Task Timeout_terminates_scan_with_sigterm_and_cleans_credentials() {
        var runner = await CreateRunnerAsync("""
                                             trap 'printf stopped > "$suite/stopped"; exit 0' TERM
                                             printf '%s' "$PWD" > "$suite/workspace"
                                             while :; do sleep .05; done
                                             """, timeout: TimeSpan.FromSeconds(1));
        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() => runner.ScanAsync(
            new WarpScanRequest(Guid.NewGuid(), WarpScanProtocol.WireGuard), NewAccount(), new InlineProgress([]),
            _timeout.Token, Guid.NewGuid()));

        Assert.Equal(HttpStatusCode.GatewayTimeout, exception.StatusCode);
        Assert.Equal("stopped",
            await File.ReadAllTextAsync(Path.Combine(_testDirectory.FullName, "stopped"), _timeout.Token));
        await AssertWorkspaceRemovedAsync();
    }

    [WarpScoutLinuxFact]
    public async Task Registration_rejects_incomplete_masque_before_import_and_cleans_credentials() {
        var runner = await CreateRunnerAsync("""
                                             [ "$#" = 7 ] && [ "$1/$2/$4/$5/$6/$7" = register/-account/-plain/-fresh/-relay/none ] || exit 30
                                             printf '%s' "$PWD" > "$suite/workspace"
                                             umask 077
                                             printf '%s' '{"id":"id","token":"registration-token-secret","private_key":"wg-private-secret","peer_public_key":"peer","ipv4":"172.16.0.2","ipv6":"2001:db8::2","masque":{"private_key":"masque-private-secret"}}' > "$3"
                                             printf '%s\n' 'wg-private-secret' >&2
                                             """);
        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            runner.RegisterAsync(true, _timeout.Token, Guid.NewGuid()));

        Assert.Equal(HttpStatusCode.BadGateway, exception.StatusCode);
        Assert.Contains("MASQUE", exception.Message);
        Assert.DoesNotContain("private-secret", exception.ToString());
        Assert.DoesNotContain("registration-token-secret", exception.ToString());
        await AssertWorkspaceRemovedAsync();
    }

    [WarpScoutLinuxFact]
    public async Task Registration_returns_wireguard_credentials_when_masque_is_optional() {
        var runner = await CreateRunnerAsync("""
                                             printf '%s' "$PWD" > "$suite/workspace"
                                             umask 077
                                             printf '%s' '{"id":"id","token":"registration-token-secret","private_key":"wg-private-secret","peer_public_key":"peer","ipv4":"172.16.0.2","ipv6":"2001:db8::2"}' > "$3"
                                             """);
        var json = await runner.RegisterAsync(false, _timeout.Token, Guid.NewGuid());

        using var result = JsonDocument.Parse(json);
        Assert.Equal("wg-private-secret", result.RootElement.GetProperty("private_key").GetString());
        Assert.False(result.RootElement.TryGetProperty("masque", out _));
        await AssertWorkspaceRemovedAsync();
    }

    private async Task<WarpScoutRunner> CreateRunnerAsync(string script, int maxJobs = 8, TimeSpan? timeout = null) {
        var path = Path.Combine(_testDirectory.FullName, "test-warpscout");
        var suite = _testDirectory.FullName.Replace("'", "'\"'\"'");
        await File.WriteAllTextAsync(path, $"#!/bin/sh\nsuite='{suite}'\n{script}\n", _timeout.Token);
        if (OperatingSystem.IsLinux())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return new WarpScoutRunner(Options.Create(new WarpScoutOptions {
            BinaryPath = path, MaxTunnelJobs = maxJobs, JobTimeout = timeout ?? TimeSpan.FromSeconds(5)
        }), _logger);
    }

    private async Task AssertWorkspaceRemovedAsync() {
        var workspace = await File.ReadAllTextAsync(Path.Combine(_testDirectory.FullName, "workspace"), _timeout.Token);
        Assert.False(Directory.Exists(workspace));
    }


    private static WarpScoutCredentials NewAccount() {
        return new WarpScoutCredentials {
            WireGuardPrivateKey = "wg-private-secret", WireGuardPeerPublicKey = "wg-peer",
            WireGuardIpv4 = "172.16.0.2/32",
            WireGuardIpv6 = "2001:db8::2/128", MasquePrivateKey = "masque-private-secret",
            MasquePeerPublicKey = "masque-peer",
            MasqueIpv4 = "172.16.0.3", MasqueIpv6 = "2001:db8::3"
        };
    }

    private sealed class RecordingLogger : ILogger<WarpScoutRunner> {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull {
            return null;
        }

        public bool IsEnabled(LogLevel logLevel) {
            return true;
        }

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) {
            Messages.Add(formatter(state, exception));
        }
    }

    private sealed class InlineProgress(List<WarpScanEvent> events) : IProgress<WarpScanEvent> {
        public void Report(WarpScanEvent value) {
            events.Add(value);
        }
    }
}