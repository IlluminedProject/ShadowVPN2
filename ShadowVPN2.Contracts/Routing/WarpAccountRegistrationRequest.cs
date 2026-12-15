namespace ShadowVPN2.Contracts.Routing;

public sealed record WarpAccountRegistrationRequest(Guid? NodeId = null, bool IncludeMasque = true);