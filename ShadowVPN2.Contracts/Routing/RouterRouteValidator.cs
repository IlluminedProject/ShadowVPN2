using FluentValidation;

namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRouteValidator : AbstractValidator<RouterRoute> {
    public RouterRouteValidator() {
        RuleFor(x => x.TargetId).NotNull().When(x => x.Kind is RouterRouteKind.Exit or RouterRouteKind.Group);
        RuleFor(x => x.TargetId).Null().When(x => x.Kind is RouterRouteKind.Local or RouterRouteKind.Block);
        RuleFor(x => x.BackupGroupId).NotNull().When(x => x.FailureAction == RouterFailureAction.BackupGroup);
        RuleFor(x => x.BackupGroupId).Null().When(x => x.FailureAction != RouterFailureAction.BackupGroup);
        RuleFor(x => x.BackupGroupId).Must((route, id) => id != route.TargetId)
            .When(x => x.BackupGroupId.HasValue && x.Kind == RouterRouteKind.Group);
    }
}