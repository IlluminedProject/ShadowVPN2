namespace ShadowVPN2.Data.SingBox;

public interface IRouterRuleSetCli {
    Task DecompileAsync(string input, string output, CancellationToken cancellationToken);
    Task CompileAsync(string input, string output, CancellationToken cancellationToken);
    Task ConvertAdGuardAsync(string input, string output, CancellationToken cancellationToken);
}