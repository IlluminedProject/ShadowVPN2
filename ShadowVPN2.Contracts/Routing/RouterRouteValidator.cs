using FluentValidation;

namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRouteValidator : AbstractValidator<RouterRoute> {
    public RouterRouteValidator() {
        RuleFor(x => x.TargetId).NotNull().WithMessage("Exit and group routes require a target")
            .When(x => x.Kind is RouterRouteKind.Exit or RouterRouteKind.Group);
        RuleFor(x => x.TargetId).Null().WithMessage("Local and block routes cannot have a target")
            .When(x => x.Kind is RouterRouteKind.Local or RouterRouteKind.Block);
        RuleFor(x => x.FailureAction).Must((route, action) =>
                route.Kind is RouterRouteKind.Exit or RouterRouteKind.Group || action == RouterFailureAction.Block)
            .WithMessage("Local and block routes only support the Block failure action");
        RuleFor(x => x.BackupGroupId).NotNull().WithMessage("BackupGroup failure action requires a backup group")
            .When(x => x.FailureAction == RouterFailureAction.BackupGroup);
        RuleFor(x => x.BackupGroupId).Null().WithMessage("Backup group is only valid with BackupGroup failure action")
            .When(x => x.FailureAction != RouterFailureAction.BackupGroup);
        RuleFor(x => x.BackupGroupId).Must((route, id) => id != route.TargetId)
            .WithMessage("Backup group must differ from the target group")
            .When(x => x.BackupGroupId.HasValue && x.Kind == RouterRouteKind.Group);
    }
}