using FluentValidation;

namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRouteValidator : AbstractValidator<RouterRoute> {
    public RouterRouteValidator() {
        RuleFor(x => x.TargetId).NotNull().WithMessage("Policy routes require a policy target")
            .When(x => x.Kind == RouterRouteKind.Policy);
        RuleFor(x => x.TargetId).Null().WithMessage("Only policy routes can have an ID target")
            .When(x => x.Kind != RouterRouteKind.Policy);
        RuleFor(x => x.TargetSelector).Must(RouterPolicyResolver.IsValidSelector)
            .WithMessage("Selector routes require a valid tag, node or exit selector")
            .When(x => x.Kind == RouterRouteKind.Selector);
        RuleFor(x => x.TargetSelector).Null().WithMessage("Only selector routes can have a selector")
            .When(x => x.Kind != RouterRouteKind.Selector);
        RuleFor(x => x.Kind).IsInEnum();
    }
}