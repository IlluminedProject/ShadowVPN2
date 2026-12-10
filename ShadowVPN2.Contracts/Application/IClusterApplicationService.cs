using ShadowVPN2.Contracts.Networking;

namespace ShadowVPN2.Contracts.Application;

public interface IClusterApplicationService {
    Task<string> GenerateNodeJoinTokenAsync(string name, HostName? domain,
        bool meshListenerOnly = false, bool siteOnly = false,
        CancellationToken cancellationToken = default);

    Task<string> GetNodeJoinTokenAsync(Guid nodeId, CancellationToken cancellationToken = default);
}