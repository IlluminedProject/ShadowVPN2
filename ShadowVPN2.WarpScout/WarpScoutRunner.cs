using System.Buffers;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.WarpScout;

public sealed class WarpScoutRunner(IOptions<WarpScoutOptions> options, ILogger<WarpScoutRunner> logger) {
    private const int MaxScanLine = 1024 * 1024;
    private const int SigInt = 2;
    private const int SigTerm = 15;
    private static readonly TimeSpan StopGrace = TimeSpan.FromSeconds(2);

    internal async Task<string> RegisterAsync(bool includeMasque, CancellationToken ct, Guid operationId) {
        ct.ThrowIfCancellationRequested();
        var workspace = CreateWorkspace();
        var succeeded = false;
        try {
            var accountPath = Path.Combine(workspace.FullName, "account.json");
            // The pinned CLI tries a third-party relay unless explicitly disabled.
            await RunAsync(workspace, ["register", "-account", accountPath, "-plain", "-fresh", "-relay", "none"],
                operationId, null, 0, false, ct);
            var result = await WarpScoutAccount.ReadRegistrationAsync(accountPath, includeMasque, ct);
            succeeded = true;
            return result;
        }
        finally {
            DeleteWorkspace(workspace, succeeded);
        }
    }

    internal Task ScanAsync(WarpScanRequest request, WarpScoutCredentials account, IProgress<WarpScanEvent> progress,
        CancellationToken ct, Guid operationId) {
        var protocol = GetProtocol(request.Protocol);
        if (request.Protocol == WarpScanProtocol.AmneziaWg && request.AmneziaWg is { } awg &&
            (awg.RandomTrailers.HasValue || awg.DisableCookies.HasValue))
            protocol = "awg31";
        return DiscoverAsync(WarpScanOperation.Scan, protocol, request.TunnelJobs, request.Interface, account, progress,
            ct, operationId, request.AmneziaWg, request.ServerName);
    }

    internal Task FindJunkAsync(WarpFindJunkRequest request, WarpScoutCredentials account,
        IProgress<WarpScanEvent> progress,
        CancellationToken ct, Guid operationId) {
        return DiscoverAsync(WarpScanOperation.FindJunk, "awg", request.TunnelJobs,
            request.Interface, account, progress, ct, operationId, i1: request.I1);
    }

    internal Task FindSniAsync(WarpFindSniRequest request, WarpScoutCredentials account,
        IProgress<WarpScanEvent> progress,
        CancellationToken ct, Guid operationId) {
        if (request.Protocol is not (WarpScanProtocol.Masque or WarpScanProtocol.MasqueH2)) {
            throw new ApplicationServiceException(HttpStatusCode.BadRequest,
                "SNI discovery requires a MASQUE protocol.");
        }

        return DiscoverAsync(WarpScanOperation.FindSni, GetProtocol(request.Protocol), request.TunnelJobs,
            request.Interface, account, progress, ct, operationId);
    }

    private async Task DiscoverAsync(WarpScanOperation operation, string protocol, int? tunnelJobs,
        string? networkInterface,
        WarpScoutCredentials account, IProgress<WarpScanEvent> progress, CancellationToken ct, Guid operationId,
        WarpAmneziaWgOptions? awg = null, string? serverName = null, string? i1 = null) {
        ct.ThrowIfCancellationRequested();
        var isScan = operation == WarpScanOperation.Scan;
        var isMasque = protocol is "masque" or "masque-h2";
        if (tunnelJobs is <= 0)
            throw new ApplicationServiceException(HttpStatusCode.BadRequest, "WarpScout tunnel jobs must be positive.");
        var maxTunnelJobs = Math.Clamp(options.Value.MaxTunnelJobs, 1, 64);
        var jobs = Math.Min(tunnelJobs ?? maxTunnelJobs, maxTunnelJobs);
        var workspace = CreateWorkspace();
        var succeeded = false;
        try {
            var accountPath = Path.Combine(workspace.FullName, "account.json");
            var arguments = GetArguments(operation, protocol, accountPath, jobs, networkInterface, awg, serverName, i1);
            await WarpScoutAccount.WriteAsync(accountPath, account, isMasque, ct);
            WarpScanEvent? final = null;
            if (!isScan)
                progress.Report(new WarpScanEvent(arguments[0]));

            var ignoredLines = 0;
            string? phase = null;
            logger.LogDebug(
                "WarpScout {Operation} {OperationId} configured for {Protocol} with {TunnelJobs} workers, interface override={HasInterface}, settings override={HasSettings}",
                arguments[0], operationId, protocol, jobs, !string.IsNullOrWhiteSpace(networkInterface),
                awg is not null || serverName is not null || i1 is not null);
            try {
                await RunAsync(workspace, arguments, operationId, line => {
                        if (isScan) {
                            if (WarpScoutOutput.ParseScanLine(line) is not { } update) {
                                ignoredLines++;
                                return;
                            }

                            if (update.Phase is { } nextPhase && nextPhase != phase) {
                                phase = nextPhase;
                                logger.LogDebug("WarpScout scan {OperationId} entered phase {Phase} ({Done}/{Total})",
                                    operationId, phase, update.Done, update.Total);
                            }

                            if (update.FinalEndpoints is not null)
                                final = update;
                            else
                                progress.Report(update);
                        }
                        else if (WarpScoutOutput.ParseFindLine(line.Span, operation, protocol) is { } result) {
                            final = result;
                        }
                    }, isScan ? MaxScanLine : WarpScoutOutput.MaxFindLine, !isScan, ct,
                    () => isScan && final?.FinalEndpoints is { } endpoints &&
                          endpoints.All(endpoint => endpoint.TornDown));
            }
            finally {
                if (ignoredLines > 0) {
                    logger.LogDebug("WarpScout scan {OperationId} ignored {IgnoredLines} unrecognized output lines",
                        operationId,
                        ignoredLines);
                }

                if (final is not null) {
                    if (isScan) {
                        if (protocol is "awg" or "awg31")
                            final = final with { BestAmneziaWg = GetEffectiveAmnezia(awg) };
                        if (isMasque)
                            final = final with { BestServerName = serverName ?? WarpScoutOutput.DefaultServerName };
                    }

                    progress.Report(final);
                }
            }

            if (final is null) {
                throw new ApplicationServiceException(HttpStatusCode.BadGateway, isScan
                    ? "WarpScout did not return a scan result."
                    : "WarpScout did not find usable settings.");
            }

            succeeded = true;
        }
        finally {
            DeleteWorkspace(workspace, succeeded);
        }
    }

    private static string GetProtocol(WarpScanProtocol protocol) {
        return protocol switch {
            WarpScanProtocol.WireGuard => "wg",
            WarpScanProtocol.AmneziaWg => "awg",
            WarpScanProtocol.Masque => "masque",
            WarpScanProtocol.MasqueH2 => "masque-h2",
            _ => throw new ApplicationServiceException(HttpStatusCode.BadRequest, "Unsupported WarpScout protocol.")
        };
    }

    private static List<string> GetArguments(WarpScanOperation operation, string protocol, string accountPath, int jobs,
        string? networkInterface, WarpAmneziaWgOptions? awg, string? serverName, string? i1) {
        var isScan = operation == WarpScanOperation.Scan;
        var isJunk = operation == WarpScanOperation.FindJunk;
        List<string> arguments = [
            operation switch {
                WarpScanOperation.Scan => "scan",
                WarpScanOperation.FindJunk => "find-junk",
                WarpScanOperation.FindSni => "find-sni",
                _ => throw new ArgumentOutOfRangeException(nameof(operation))
            },
            "-plain", "-account", accountPath
        ];
        if (isScan)
            arguments.AddRange(["-stream-json", "-no-report", "-tun-ping"]);
        // find-junk fixes its protocol and does not define a -proto flag.
        if (!isJunk)
            arguments.AddRange(["-proto", protocol]);
        arguments.AddRange(["-jt", jobs.ToString(CultureInfo.InvariantCulture)]);
        if (!string.IsNullOrWhiteSpace(networkInterface)) {
            if (!OperatingSystem.IsLinux() || networkInterface.Length > 15 || networkInterface.Any(char.IsControl)) {
                throw new ApplicationServiceException(HttpStatusCode.BadRequest,
                    "Invalid WarpScout network interface.");
            }

            arguments.AddRange(["-interface", networkInterface]);
        }

        if (serverName is not null) {
            if (protocol is not ("masque" or "masque-h2") || serverName.Length > 253 ||
                Uri.CheckHostName(serverName) != UriHostNameType.Dns)
                throw new ApplicationServiceException(HttpStatusCode.BadRequest, "Invalid MASQUE server name.");
            arguments.AddRange(["-masque-sni", serverName]);
        }

        if (awg is not null) {
            if (protocol is not ("awg" or "awg31") || awg.HeaderProtectionKey is not null ||
                awg.S1.HasValue || awg.S2.HasValue || awg.S3.HasValue || awg.S4.HasValue ||
                awg.H1 is not null || awg.H2 is not null || awg.H3 is not null || awg.H4 is not null ||
                awg.I2 is not null || awg.I3 is not null || awg.I4 is not null || awg.I5 is not null) {
                throw new ApplicationServiceException(HttpStatusCode.BadRequest,
                    "The selected AmneziaWG settings are unsupported by WarpScout.");
            }

            var effective = GetEffectiveAmnezia(awg);
            if (effective.Jc is < 1 or > 128 || effective.Jmin > effective.Jmax || effective.Jmax > 1280)
                throw new ApplicationServiceException(HttpStatusCode.BadRequest, "Invalid AmneziaWG junk settings.");
            AddNumber("-jc", awg.Jc);
            AddNumber("-jmin", awg.Jmin);
            AddNumber("-jmax", awg.Jmax);
            if (protocol == "awg31") {
                // Match the exit parameters. WarpScout's own AWG31 padding default is 16-128.
                arguments.AddRange([
                    "-padding", "0", awg.RandomTrailers == true
                        ? "-random-trailers=true"
                        : "-random-trailers=false"
                ]);
                if (awg.DisableCookies == true)
                    arguments.Add("-disable-cookies");
            }

            i1 = awg.I1;
        }

        if (i1 is not null) {
            if (i1 is not ("" or "none") && !WarpScoutOutput.IsI1Chain(i1))
                throw new ApplicationServiceException(HttpStatusCode.BadRequest, "Invalid AmneziaWG I1 setting.");
            arguments.AddRange(["-i1", i1 is "" or "none" ? "none" : i1]);
        }
        else if (isJunk) {
            arguments.AddRange(["-gen-i1", "random"]);
        }

        return arguments;

        void AddNumber(string flag, uint? number) {
            if (number is { } value)
                arguments.AddRange([flag, value.ToString(CultureInfo.InvariantCulture)]);
        }
    }

    private static WarpAmneziaWgOptions GetEffectiveAmnezia(WarpAmneziaWgOptions? awg) {
        return new WarpAmneziaWgOptions {
            Jc = awg?.Jc ?? 6, Jmin = awg?.Jmin ?? 10, Jmax = awg?.Jmax ?? 50,
            I1 = awg?.I1 == "none" ? "" : awg?.I1 ?? WarpScoutOutput.DefaultI1,
            RandomTrailers = awg?.RandomTrailers, DisableCookies = awg?.DisableCookies
        };
    }

    private async Task RunAsync(DirectoryInfo workspace, List<string> arguments, Guid operationId,
        Action<ReadOnlyMemory<char>>? onLine,
        int maxLine, bool interrupt, CancellationToken ct, Func<bool>? allowNonzeroExit = null) {
        var settings = options.Value;
        if (string.IsNullOrWhiteSpace(settings.BinaryPath) || settings.JobTimeout <= TimeSpan.Zero ||
            settings.MaxJobTimeout <= TimeSpan.Zero || settings.MaxJobTimeout > TimeSpan.FromHours(1) ||
            settings.JobTimeout > settings.MaxJobTimeout) {
            throw new ApplicationServiceException(HttpStatusCode.ServiceUnavailable,
                "Invalid WarpScout configuration.");
        }

        using var job = CancellationTokenSource.CreateLinkedTokenSource(ct);
        job.CancelAfter(settings.JobTimeout);
        using var drain = new CancellationTokenSource();
        using var process = new Process {
            StartInfo = new ProcessStartInfo {
                FileName = settings.BinaryPath,
                WorkingDirectory = workspace.FullName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8
            }
        };
        foreach (var argument in arguments)
            process.StartInfo.ArgumentList.Add(argument);
        process.StartInfo.Environment["NO_COLOR"] = "1";
        process.StartInfo.Environment["TMPDIR"] = workspace.FullName;
        process.StartInfo.Environment["TMP"] = workspace.FullName;
        process.StartInfo.Environment["TEMP"] = workspace.FullName;

        ct.ThrowIfCancellationRequested();
        try {
            process.Start();
        }
        catch (Win32Exception exception) {
            logger.LogWarning("Could not start WarpScout {Operation} {OperationId}: OS error {NativeErrorCode}",
                arguments[0], operationId, exception.NativeErrorCode);
            throw new ApplicationServiceException(HttpStatusCode.ServiceUnavailable,
                "WarpScout is unavailable on this node.");
        }

        logger.LogDebug("Started WarpScout {Operation} {OperationId} as PID {ProcessId} with timeout {JobTimeout}",
            arguments[0], operationId, process.Id, settings.JobTimeout);

        process.StandardInput.Close();
        var stdout = onLine is null
            ? process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, drain.Token)
            : ReadLinesAsync(process.StandardOutput, maxLine, onLine, drain.Token);
        var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, drain.Token);
        var output = Task.WhenAll(stdout, stderr);
        try {
            try {
                await process.WaitForExitAsync(job.Token);
            }
            catch (OperationCanceledException) when (job.IsCancellationRequested) {
                logger.LogDebug("Stopping WarpScout {Operation} {OperationId} PID {ProcessId} due to {Reason}",
                    arguments[0], operationId, process.Id, ct.IsCancellationRequested ? "cancellation" : "timeout");
                await StopAsync(process, interrupt, operationId);
            }
        }
        finally {
            // Drain after signalling so Ctrl+C can return find-junk/find-sni's best candidate.
            drain.CancelAfter(StopGrace);
            try {
                await output;
            }
            catch (OperationCanceledException) when (drain.IsCancellationRequested) {
                if (!job.IsCancellationRequested) {
                    throw new ApplicationServiceException(HttpStatusCode.BadGateway,
                        "WarpScout did not close its output.");
                }
            }
            catch (IOException) when (job.IsCancellationRequested) { }
            catch (IOException) {
                throw new ApplicationServiceException(HttpStatusCode.BadGateway, "WarpScout output could not be read.");
            }
        }

        logger.LogDebug("WarpScout {Operation} {OperationId} PID {ProcessId} exited with code {ExitCode}",
            arguments[0], operationId, process.Id, process.ExitCode);
        ct.ThrowIfCancellationRequested();
        if (job.IsCancellationRequested)
            throw new ApplicationServiceException(HttpStatusCode.GatewayTimeout, "WarpScout reached the time limit.");
        if (process.ExitCode != 0 && !(process.ExitCode == 1 && allowNonzeroExit?.Invoke() == true)) {
            throw new ApplicationServiceException(HttpStatusCode.BadGateway,
                $"WarpScout did not complete successfully (exit code {process.ExitCode}).");
        }
    }

    private async Task StopAsync(Process process, bool interrupt, Guid operationId) {
        if (OperatingSystem.IsLinux()) {
            if (interrupt && await SignalAndWaitAsync(process, SigInt))
                return;
            if (await SignalAndWaitAsync(process, SigTerm))
                return;
        }

        if (process.HasExited)
            return;
        logger.LogWarning("Force-killing WarpScout operation {OperationId} PID {ProcessId}",
            operationId, process.Id);
        try {
            process.Kill(true);
        }
        catch (InvalidOperationException) when (process.HasExited) { }

        await process.WaitForExitAsync();
    }

    private static async Task<bool> SignalAndWaitAsync(Process process, int signal) {
        if (process.HasExited)
            return true;
        if (Kill(process.Id, signal) != 0)
            return process.HasExited;
        try {
            await process.WaitForExitAsync().WaitAsync(StopGrace);
            return true;
        }
        catch (TimeoutException) {
            return false;
        }
    }

    [DllImport("libc", EntryPoint = "kill")]
    private static extern int Kill(int pid, int signal);

    private static DirectoryInfo CreateWorkspace() {
        try {
            if (!OperatingSystem.IsWindows())
                return Directory.CreateTempSubdirectory("shadowvpn-warp-"); // Unix mode 0700.

            using var identity = WindowsIdentity.GetCurrent();
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
                AccessControlType.Allow));
            var workspace = new DirectoryInfo(Path.Combine(Path.GetTempPath(), $"shadowvpn-warp-{Guid.NewGuid():N}"));
            workspace.Create(security);
            return workspace;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) {
            throw new ApplicationServiceException(HttpStatusCode.ServiceUnavailable,
                "Could not create private WarpScout storage.");
        }
    }

    private void DeleteWorkspace(DirectoryInfo workspace, bool operationSucceeded) {
        try {
            workspace.Delete(true);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) {
            if (!operationSucceeded) {
                logger.LogWarning(exception, "Could not remove private WarpScout storage after operation failure");
                return;
            }

            throw new ApplicationServiceException(HttpStatusCode.InternalServerError,
                "Could not remove private WarpScout storage.");
        }
    }

    private static async Task ReadLinesAsync(StreamReader reader, int maxLine, Action<ReadOnlyMemory<char>> onLine,
        CancellationToken ct) {
        var readBuffer = ArrayPool<char>.Shared.Rent(4096);
        var line = ArrayPool<char>.Shared.Rent(Math.Min(4096, maxLine));
        var length = 0;
        var overLimit = false;
        try {
            int read;
            while ((read = await reader.ReadAsync(readBuffer.AsMemory(), ct)) != 0) {
                var start = 0;
                while (start < read) {
                    var newline = Array.IndexOf(readBuffer, '\n', start, read - start);
                    var end = newline < 0 ? read : newline;
                    var count = end - start;
                    if (count > maxLine - length)
                        overLimit = true;
                    if (!overLimit) {
                        if (count > line.Length - length) {
                            var larger = ArrayPool<char>.Shared.Rent(Math.Max(line.Length * 2, length + count));
                            line.AsSpan(0, length).CopyTo(larger);
                            ArrayPool<char>.Shared.Return(line, true);
                            line = larger;
                        }

                        readBuffer.AsSpan(start, count).CopyTo(line.AsSpan(length));
                        length += count;
                    }

                    if (newline >= 0) {
                        if (!overLimit && length != 0)
                            onLine(line.AsMemory(0, length));
                        length = 0;
                        overLimit = false;
                    }

                    start = end + 1;
                }
            }

            if (!overLimit && length != 0)
                onLine(line.AsMemory(0, length));
        }
        finally {
            ArrayPool<char>.Shared.Return(readBuffer, true);
            ArrayPool<char>.Shared.Return(line, true);
        }
    }
}