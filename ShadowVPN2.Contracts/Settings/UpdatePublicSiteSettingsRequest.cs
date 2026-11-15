using System.ComponentModel.DataAnnotations;

namespace ShadowVPN2.Contracts.Settings;

public sealed class UpdatePublicSiteSettingsRequest : IValidatableObject {
    public bool Enabled { get; set; }
    [Url] public string? SourceUrl { get; set; }
    [Required] [MinLength(2)] public string PanelPath { get; set; } = "/panel";

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext) {
        if (Enabled && string.IsNullOrWhiteSpace(SourceUrl)) {
            yield return new ValidationResult("Source URL is required when the public site is enabled.",
                [nameof(SourceUrl)]);
        }
    }
}