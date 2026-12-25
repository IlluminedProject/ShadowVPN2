using Microsoft.Extensions.Logging.Abstractions;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuntimeClient(SingBoxRuntimeEndpoint endpoint) {
    private readonly SingBoxRuntimeClient client = new(endpoint,
        NullLogger<SingBoxRuntimeClient>.Instance);

    public Task<IReadOnlyList<RuntimeFailoverSnapshotDto>> GetFailoversAsync(CancellationToken ct) {
        return client.GetFailoversAsync(ct);
    }
}