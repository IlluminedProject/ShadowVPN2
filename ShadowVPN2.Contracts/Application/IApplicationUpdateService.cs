using ShadowVPN2.Contracts.Networking;

namespace ShadowVPN2.Contracts.Application;

public interface IApplicationUpdateService {
    Task<UpdateAvailabilityResponse> CheckAsync(CancellationToken cancellationToken = default,
        bool forceRefresh = false);

    Task<ClusterUpdateResponse?> GetStatusAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyDictionary<string, string>> GetImageTagsAsync(IEnumerable<string> digests,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ApplicationUpdateHistoryResponse>>
        GetHistoryAsync(CancellationToken cancellationToken = default);

    Task<ClusterUpdateResponse> StartAsync(bool backwardCompatible, CancellationToken cancellationToken = default);
    Task<ClusterUpdateResponse> CancelAsync(Guid updateId, CancellationToken cancellationToken = default);
}