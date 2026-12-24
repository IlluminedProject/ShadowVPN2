using System.Net;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.Claims;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.RenderTree;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.JSInterop;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Nodes;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Frontend.Components.Router;
using ShadowVPN2.Frontend.Pages;
using Xunit;

namespace ShadowVPN2.Frontend.Tests;

#pragma warning disable BL0006 // Dispatch browser events through the real Razor render tree.
internal sealed class RouterPageRenderer(ServiceProvider services, List<RouterSettingsDto> savedSettings) :
    Renderer(services, services.GetRequiredService<ILoggerFactory>()) {
    private int _root;

    public override Dispatcher Dispatcher { get; } = Dispatcher.CreateDefault();

    public IReadOnlyList<RouterSettingsDto> SavedSettings {
        get => savedSettings;
    }

    public static async Task<RouterPageRenderer> OpenAsync(RouterSettingsResponse settings,
        RouterRuleSetIndexResponse? index = null, bool failIndexLoad = false,
        bool viewSecrets = false) {
        var service = DispatchProxy.Create<IRouterApplicationService, RouterApi>();
        var api = (RouterApi)service;
        api.Settings = settings;
        api.Index = failIndexLoad ? null : index ?? new RouterRuleSetIndexResponse();
        var provider = new ServiceCollection().AddLogging()
            .AddSingleton<IErrorBoundaryLogger, TestErrorLogger>()
            .AddAuthorizationCore(options => {
                options.AddPolicy("Settings.Manage", policy => policy.RequireAuthenticatedUser());
                options.AddPolicy("Settings.ViewSecrets", policy => policy.RequireAssertion(_ => viewSecrets));
            })
            .AddCascadingAuthenticationState()
            .AddSingleton<AuthenticationStateProvider, TestAuthentication>()
            .AddSingleton<IJSRuntime, TestBrowser>()
            .AddSingleton(service)
            .BuildServiceProvider();
        var renderer = new RouterPageRenderer(provider, api.Saves);
        try {
            await renderer.Dispatcher.InvokeAsync(() => {
                renderer._root = renderer.AssignRootComponentId(renderer.InstantiateComponent(typeof(AdminRouter)));
                return renderer.RenderRootComponentAsync(renderer._root, ParameterView.Empty);
            });
            return renderer;
        }
        catch {
            await renderer.DisposeAsync();
            throw;
        }
    }

    public Task<XElement> ReadAsync() {
        return Dispatcher.InvokeAsync(Read);
    }

    public Task ClickAsync(string name, Func<XElement, XElement>? scope = null) {
        return DispatchAsync(
            tree => Assert.Single((scope?.Invoke(tree) ?? tree).Descendants("button"), button =>
                (string?)button.Attribute("aria-label") == name ||
                string.Concat(button.Nodes().OfType<XText>()).Trim() == name ||
                button.Element("span")?.Value == name), "onclick", new MouseEventArgs());
    }

    public Task InputAsync(string id, string value) {
        return EditFieldAsync(id, value, "oninput");
    }

    public Task ChangeAsync(string id, string value) {
        return EditFieldAsync(id, value, "onchange");
    }

    public Task CheckAsync(string id, bool value) {
        return EditFieldAsync(id, value, "onchange");
    }

    public Task SubmitAsync() {
        return DispatchAsync(tree => Assert.Single(tree.Descendants("form")), "onsubmit", EventArgs.Empty);
    }

    public Task ReorderSourceAsync(Guid id, int index) {
        return Dispatcher.InvokeAsync(() => {
            var browser = (TestBrowser)services.GetRequiredService<IJSRuntime>();
            return (browser.RuleSets ?? throw new InvalidOperationException("Rule-set reorder is unavailable."))
                .ReorderAsync(id.ToString(), index);
        });
    }

    public Task ProtocolKeyAsync(string key) {
        return Dispatcher.InvokeAsync(() =>
            services.GetRequiredService<IJSRuntime>() is TestBrowser { ProtocolPicker: { } picker }
                ? picker.HandleKeyAsync(key)
                : throw new InvalidOperationException("No protocol picker was opened."));
    }

    // Both Escape and a backdrop click invoke this callback through the shared dialog module.
    public Task CancelDrawerAsync() {
        return Dispatcher.InvokeAsync(() =>
            services.GetRequiredService<IJSRuntime>() is TestBrowser { Drawer: { } drawer }
                ? drawer.CancelAsync()
                : throw new InvalidOperationException("No router drawer was opened."));
    }

    private Task EditFieldAsync(string id, object value, string eventName) {
        return DispatchAsync(
            tree => Assert.Single(tree.Descendants(), element => (string?)element.Attribute("id") == id),
            eventName, new ChangeEventArgs { Value = value });
    }

    private Task DispatchAsync(Func<XElement, XElement> find, string eventName, EventArgs args) {
        return Dispatcher.InvokeAsync(() => {
            var element = find(Read());
            var handler = Assert.Single(element.Annotations<DomEvent>(), candidate => candidate.Name == eventName);
            return DispatchEventAsync(handler.Id, null, args);
        });
    }

    private XElement Read() {
        var root = new XElement("root");
        AddComponent(root, _root);
        return root;
    }

    private void AddComponent(XElement parent, int componentId) {
        var frames = GetCurrentRenderTreeFrames(componentId);
        AddFrames(parent, frames.Array.AsSpan(0, frames.Count));
    }

    private void AddFrames(XElement parent, ReadOnlySpan<RenderTreeFrame> frames) {
        for (var i = 0; i < frames.Length;) {
            var frame = frames[i];
            switch (frame.FrameType) {
                case RenderTreeFrameType.Element:
                    var end = i + frame.ElementSubtreeLength;
                    var element = new XElement(frame.ElementName);
                    parent.Add(element);
                    while (++i < end && frames[i].FrameType == RenderTreeFrameType.Attribute) {
                        var attr = frames[i];
                        if (attr.AttributeEventHandlerId != 0)
                            element.AddAnnotation(new DomEvent(attr.AttributeName, attr.AttributeEventHandlerId));
                        else if (attr.AttributeValue is { } value and not false && !attr.AttributeName.StartsWith('_'))
                            element.SetAttributeValue(attr.AttributeName, value);
                    }

                    AddFrames(element, frames[i..end]);
                    i = end;
                    break;
                case RenderTreeFrameType.Component:
                    AddComponent(parent, frame.ComponentId);
                    i += frame.ComponentSubtreeLength;
                    break;
                case RenderTreeFrameType.Region:
                    AddFrames(parent, frames[(i + 1)..(i + frame.RegionSubtreeLength)]);
                    i += frame.RegionSubtreeLength;
                    break;
                case RenderTreeFrameType.Text:
                    parent.Add(new XText(frame.TextContent));
                    i++;
                    break;
                case RenderTreeFrameType.Markup:
                    parent.Add(new XText(WebUtility.HtmlDecode(frame.MarkupContent)));
                    i++;
                    break;
                default:
                    i++;
                    break;
            }
        }
    }

    protected override Task UpdateDisplayAsync(in RenderBatch renderBatch) {
        return Task.CompletedTask;
    }

    protected override void HandleException(Exception exception) {
        ExceptionDispatchInfo.Throw(exception);
    }

    protected override IComponent ResolveComponentForRenderMode(Type componentType, int? parentComponentId,
        IComponentActivator componentActivator, IComponentRenderMode renderMode) {
        return componentActivator.CreateInstance(componentType);
    }

    public new async ValueTask DisposeAsync() {
        await base.DisposeAsync();
        await services.DisposeAsync();
    }

    private sealed record DomEvent(string Name, ulong Id);

    private sealed class TestErrorLogger : IErrorBoundaryLogger {
        public ValueTask LogErrorAsync(Exception exception) {
            return ValueTask.FromException(exception);
        }
    }

    private sealed class TestAuthentication : AuthenticationStateProvider {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() {
            return Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity("Router tests"))));
        }
    }

    private sealed class TestBrowser : IJSRuntime, IJSObjectReference {
        public RouterDrawer? Drawer { get; private set; }
        public RouterRuleSetsTab? RuleSets { get; private set; }
        public RouterProtocolPicker? ProtocolPicker { get; private set; }

        public ValueTask DisposeAsync() {
            return ValueTask.CompletedTask;
        }

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, object?[]? args) {
            return InvokeAsync<TValue>(identifier, CancellationToken.None, args);
        }

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, CancellationToken cancellationToken,
            object?[]? args) {
            if (identifier == "import") return ValueTask.FromResult((TValue)(object)this);
            if (identifier == "open" && args?[1] is DotNetObjectReference<RouterDrawer> reference)
                Drawer = reference.Value;
            if (identifier == "attach" && args is [_, DotNetObjectReference<RouterRuleSetsTab> sources, ..])
                RuleSets = sources.Value;
            if (identifier == "attach" && args is [_, _, _, DotNetObjectReference<RouterProtocolPicker> picker])
                ProtocolPicker = picker.Value;
            return ValueTask.FromResult(default(TValue)!);
        }
    }

    public class RouterApi : DispatchProxy {
        public RouterSettingsResponse Settings { get; set; } = default!;
        public RouterRuleSetIndexResponse? Index { get; set; }
        public List<RouterSettingsDto> Saves { get; } = [];
        public List<RouterRuleSetRefreshRequest> Refreshes { get; } = [];

        protected override object Invoke(MethodInfo? targetMethod, object?[]? args) {
            return targetMethod?.Name switch {
                nameof(IRouterApplicationService.GetSettingsAsync) => Task.FromResult(Settings),
                nameof(IRouterApplicationService.GetNodesAsync) => Task.FromResult<IReadOnlyList<NodeResponse>>([]),
                nameof(IRouterApplicationService.ParseExternalProxiesAsync) =>
                    Task.FromResult<IReadOnlyList<ExternalProxyCandidateResponse>>([
                        new ExternalProxyCandidateResponse("Replacement", "socks", "replacement.example:1080",
                            """{"type":"socks","password":"draft-secret"}""")
                    ]),
                nameof(IRouterApplicationService.GetExternalProxySecretAsync) => Task.FromResult(
                    new ExternalProxySecretResponse((Guid)args![0]!, "socks", "proxy.example:1080",
                        "{\n  \"password\": \"example-secret\"\n}")),
                nameof(IRouterApplicationService.GetRuleSetIndexAsync) => Index is { } index
                    ? Task.FromResult(index)
                    : Task.FromException<RouterRuleSetIndexResponse>(
                        new ApplicationServiceException(HttpStatusCode.ServiceUnavailable)),
                nameof(IRouterApplicationService.SubscribeRuleSetIndexAsync) => SubscribeAsync(
                    (Func<RouterRuleSetIndexResponse, Task>)args![0]!),
                nameof(IRouterApplicationService.SaveSettingsAsync) => Save((RouterSettingsRequest)args![0]!),
                nameof(IRouterApplicationService.RefreshRuleSetsAsync) => Refresh(
                    (RouterRuleSetRefreshRequest)args![0]!),
                _ => throw new NotSupportedException(targetMethod?.Name)
            };
        }

        private async Task<IAsyncDisposable> SubscribeAsync(Func<RouterRuleSetIndexResponse, Task> update) {
            await update(Index ?? throw new ApplicationServiceException(HttpStatusCode.ServiceUnavailable));
            return new Subscription();
        }

        private Task<RouterRuleSetRefreshResponse> Refresh(RouterRuleSetRefreshRequest request) {
            Refreshes.Add(request);
            return Task.FromResult(new RouterRuleSetRefreshResponse { Queued = true, QueuedSources = 1 });
        }

        private Task Save(RouterSettingsRequest request) {
            Saves.Add(
                JsonSerializer.Deserialize<RouterSettingsDto>(JsonSerializer.SerializeToUtf8Bytes(request.Router))!);
            return Task.CompletedTask;
        }

        private sealed class Subscription : IAsyncDisposable {
            public ValueTask DisposeAsync() {
                return ValueTask.CompletedTask;
            }
        }
    }
}
#pragma warning restore BL0006