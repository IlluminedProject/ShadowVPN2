using FluentValidation;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Protocols;

namespace ShadowVPN2.Data.Routing;

public sealed class RouterSettingsService(
    GlobalConfigurationService globalConfigurationService,
    RouterSettingsValidator validator) {
    public async Task<RouterSettingsResponse> GetAsync(CancellationToken cancellationToken = default) {
        var configuration = await globalConfigurationService.GetAsync(cancellationToken);
        return new RouterSettingsResponse { Router = configuration.Router };
    }

    public async Task UpdateAsync(RouterSettingsRequest request, CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(request);
        await validator.ValidateAndThrowAsync(request, cancellationToken);
        await globalConfigurationService.UpdateAsync(configuration => {
            configuration.Router = request.Router;
            GlobalConfigurationValidator.Validate(configuration);
        }, cancellationToken);
    }
}