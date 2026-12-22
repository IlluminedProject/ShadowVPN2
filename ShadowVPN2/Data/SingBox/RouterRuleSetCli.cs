using System.Diagnostics;
using Microsoft.Extensions.Options;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuleSetCli(IOptions<SingBoxOptions> options) : IRouterRuleSetCli {
    public Task DecompileAsync(string input, string output, CancellationToken cancellationToken) {
        return RunAsync(["rule-set", "decompile", "--output", output, input], cancellationToken);
    }

    public Task CompileAsync(string input, string output, CancellationToken cancellationToken) {
        return RunAsync(["rule-set", "compile", "--output", output, input], cancellationToken);
    }

    public Task ConvertAdGuardAsync(string input, string output, CancellationToken cancellationToken) {
        return RunAsync(["rule-set", "convert", "--type", "adguard", "--output", output, input], cancellationToken);
    }

    private async Task RunAsync(string[] arguments, CancellationToken cancellationToken) {
        cancellationToken.ThrowIfCancellationRequested();
        var start = new ProcessStartInfo(options.Value.BinaryPath ?? "sing-box") {
            UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true,
            CreateNoWindow = true
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start sing-box");
        var stdout = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
        var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
        try {
            await process.WaitForExitAsync(cancellationToken);
        }
        catch (OperationCanceledException) {
            if (!process.HasExited) process.Kill(true);
            await process.WaitForExitAsync();
            throw;
        }
        finally {
            await Task.WhenAll(stdout, stderr);
        }

        if (process.ExitCode != 0)
            throw new InvalidDataException($"sing-box rule-set {arguments[1]} failed (exit {process.ExitCode})");
    }
}