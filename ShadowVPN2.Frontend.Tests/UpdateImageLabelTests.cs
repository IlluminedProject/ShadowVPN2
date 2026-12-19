using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ShadowVPN2.Frontend.Components;
using Xunit;

namespace ShadowVPN2.Frontend.Tests;

public sealed class UpdateImageLabelTests {
    private const string Digest = "sha256:10df9da407e8c7c1bc7ca8591efcc455f687a71455b4c6d1621cfadd11b7b7e4";

    [Theory]
    [InlineData("sha-462dfbe9a8ce67d3adb4b0b3c8de5a6c0c6c5fd8", "sha-462dfbe9a8ce67d3adb4b0b3c8de5a6c0c6c5fd8")]
    [InlineData(null, "sha256:10df9da407e8")]
    public async Task Render_shows_tag_or_short_digest_and_keeps_full_digest_in_tooltip(string? tag, string label) {
        using var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        await using var renderer = new HtmlRenderer(services, services.GetRequiredService<ILoggerFactory>());
        var html = await renderer.Dispatcher.InvokeAsync(async () => {
            var rendered = await renderer.RenderComponentAsync<UpdateImageLabel>(
                ParameterView.FromDictionary(new Dictionary<string, object?> {
                    [nameof(UpdateImageLabel.Digest)] = Digest, [nameof(UpdateImageLabel.ShaTag)] = tag
                }));
            return rendered.ToHtmlString();
        });

        Assert.Contains($"title=\"{Digest}\">{label}", html);
        Assert.DoesNotContain($">{Digest}", html);
    }
}