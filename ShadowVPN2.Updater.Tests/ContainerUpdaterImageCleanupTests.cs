using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ShadowVPN2.Infrastructure.Containers.Docker;
using Xunit;

namespace ShadowVPN2.Updater.Tests;

public sealed class ContainerUpdaterImageCleanupTests {
    private const string AppRepository = "registry.example:5000/example/shadowvpn2";
    private const string UpdaterRepository = "ghcr.io/example/shadowvpn2-updater";
    private const string ProjectSource = "https://github.com/IlluminedProject/ShadowVPN2";
    private static readonly string Digest = ImageId('d');
    private static readonly string UpdatedImage = $"{AppRepository}@{Digest}";

    private static string TargetImagePath {
        get => $"/images/{Uri.EscapeDataString(UpdatedImage)}/json";
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Cleanup_only_runs_after_candidate_is_healthy_and_never_targets_used_or_unrelated_images(
        bool healthy) {
        var restartPolicyRestored = false;
        using var handler = new DockerHandler((method, path) => (method, path) switch {
            ("GET", "/containers/shadowvpn2-rollback/json") when restartPolicyRestored =>
                ContainerResponse("original", ImageId('a'), AppRepository + ":old", "healthy", false),
            ("GET", "/containers/shadowvpn2-rollback/json") => Response(HttpStatusCode.NotFound),
            ("GET", "/containers/shadowvpn2/json") =>
                ContainerResponse("original", ImageId('a'), AppRepository + ":old", "healthy"),
            ("GET", _) when path == TargetImagePath => TargetImageResponse(),
            ("POST", "/containers/create?name=shadowvpn2") => JsonResponse(new { Id = "candidate" }),
            ("GET", "/containers/candidate/json") =>
                ContainerResponse("candidate", ImageId('b'), UpdatedImage, healthy ? "healthy" : "unhealthy"),
            ("POST", "/containers/candidate/update") => MarkUpdated(),
            ("GET", "/images/json") => JsonResponse(new[] {
                Summary('a', repoDigests: [$"{AppRepository}@{ImageId('a')}"]),
                Summary('b', [AppRepository + ":latest"]),
                Summary('c', [UpdaterRepository + ":current"]),
                Summary('e', [UpdaterRepository + ":pinned-by-stopped-container"]),
                Summary('f', [UpdaterRepository + ":old"]),
                Summary('1', ["<none>:<none>"], source: ProjectSource),
                Summary('2', [AppRepository + "-other:latest"]),
                Summary('3', [UpdaterRepository + ":alias", "other/service:latest"], source: ProjectSource),
                Summary('4', source: "https://github.com/example/other"),
                Summary('5', [AppRepository + ":concurrently-used"])
            }),
            ("GET", "/containers/json?all=true") => JsonResponse(new[] {
                new { ImageID = ImageId('b'), State = "running" },
                new { ImageID = ImageId('c'), State = "running" },
                new { ImageID = ImageId('e'), State = "exited" }
            }),
            ("DELETE", _) when path == DeleteImagePath('5') => Response(HttpStatusCode.Conflict),
            ("DELETE", _) => Response(HttpStatusCode.OK),
            ("POST", _) when path.StartsWith("/containers/", StringComparison.Ordinal) => Response(HttpStatusCode.OK),
            _ => throw new InvalidOperationException($"Unexpected Docker request: {method} {path}")
        });
        using var docker = CreateDockerClient(handler);
        var updater = new ContainerUpdater(docker, NullLogger<ContainerUpdater>.Instance,
            Options.Create(new UpdaterOptions { ImageReference = UpdaterRepository + ":current" }));

        if (!healthy) {
            var failure =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    updater.UpdateAsync(Digest, CancellationToken.None));
            Assert.Contains("unhealthy", failure.Message);
            Assert.DoesNotContain(handler.Requests,
                request => request.Path.StartsWith("/images/", StringComparison.Ordinal) &&
                           request != ("GET", TargetImagePath));
            Assert.Contains(("POST", "/containers/original/start"), handler.Requests);
            return;
        }

        await updater.UpdateAsync(Digest, CancellationToken.None);

        var rollbackRemoval = handler.Requests.IndexOf(("DELETE", "/containers/original?force=true&v=false"));
        Assert.True(rollbackRemoval > handler.Requests.IndexOf(("POST", "/containers/candidate/update")));
        Assert.True(handler.Requests.IndexOf(("GET", "/images/json")) > rollbackRemoval);
        Assert.Equal(new[] { DeleteImagePath('a'), DeleteImagePath('f'), DeleteImagePath('1'), DeleteImagePath('5') },
            handler.Requests.Where(request => request.Method == "DELETE" &&
                                              request.Path.StartsWith("/images/", StringComparison.Ordinal))
                .Select(request => request.Path));

        HttpResponseMessage MarkUpdated() {
            restartPolicyRestored = true;
            return Response(HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task Already_healthy_update_retains_success_when_an_image_delete_fails() {
        using var handler = new DockerHandler((method, path) => (method, path) switch {
            ("GET", "/containers/shadowvpn2-rollback/json") => Response(HttpStatusCode.NotFound),
            ("GET", "/containers/shadowvpn2/json") => ContainerResponse("current", ImageId('b'),
                AppRepository + ":latest",
                "healthy"),
            ("GET", _) when path == TargetImagePath => TargetImageResponse(),
            ("GET", "/containers/shadowvpn2-updater/json") =>
                ContainerResponse("updater", ImageId('c'), UpdaterRepository + ":current", "healthy"),
            ("GET", "/images/json") => JsonResponse(new[] {
                Summary('a', [AppRepository + ":old"]), Summary('f', [UpdaterRepository + ":old"])
            }),
            ("GET", "/containers/json?all=true") => JsonResponse(new[] { new { ImageID = ImageId('b') } }),
            ("DELETE", _) when path == DeleteImagePath('a') => Response(HttpStatusCode.InternalServerError),
            ("DELETE", _) when path == DeleteImagePath('f') => Response(HttpStatusCode.NotFound),
            _ => throw new InvalidOperationException($"Unexpected Docker request: {method} {path}")
        });
        using var docker = CreateDockerClient(handler);
        var updater = new ContainerUpdater(docker, NullLogger<ContainerUpdater>.Instance,
            Options.Create(new UpdaterOptions()));

        await updater.UpdateAsync(Digest, CancellationToken.None);

        Assert.Equal(new[] { DeleteImagePath('a'), DeleteImagePath('f') },
            handler.Requests.Where(request => request.Method == "DELETE").Select(request => request.Path));
    }

    private static string ImageId(char digit) {
        return "sha256:" + new string(digit, 64);
    }

    private static string DeleteImagePath(char digit) {
        return $"/images/{Uri.EscapeDataString(ImageId(digit))}?force=false&noprune=false";
    }

    private static object Summary(char digit, string[]? repoTags = null, string[]? repoDigests = null,
        string? source = null) {
        return new {
            Id = ImageId(digit), RepoTags = repoTags, RepoDigests = repoDigests,
            Labels = source is null
                ? null
                : new Dictionary<string, string> { ["org.opencontainers.image.source"] = source }
        };
    }

    private static HttpResponseMessage TargetImageResponse() {
        return JsonResponse(new { Id = ImageId('b'), RepoDigests = new[] { UpdatedImage } });
    }

    private static HttpResponseMessage ContainerResponse(string id, string imageId, string reference, string status,
        bool running = true) {
        return JsonResponse(new {
            Id = id,
            Image = imageId,
            State = new { Running = running, Health = new { Status = status } },
            Config = new {
                Image = reference,
                Labels = new Dictionary<string, string> { ["com.docker.compose.service"] = "shadowvpn2" }
            },
            HostConfig = new { RestartPolicy = new { Name = "unless-stopped", MaximumRetryCount = 0 } }
        });
    }

    private static HttpResponseMessage Response(HttpStatusCode status) {
        return new HttpResponseMessage(status);
    }

    private static HttpResponseMessage JsonResponse(object value) {
        return new HttpResponseMessage(HttpStatusCode.OK) {
            Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json")
        };
    }

    private static DockerApiClient CreateDockerClient(HttpMessageHandler handler) {
        var docker = new DockerApiClient(NullLogger<DockerApiClient>.Instance);
        var field = typeof(DockerApiClient).GetField("_http", BindingFlags.Instance | BindingFlags.NonPublic)!;
        ((HttpClient)field.GetValue(docker)!).Dispose();
        field.SetValue(docker, new HttpClient(handler, false) { BaseAddress = new Uri("http://localhost/") });
        return docker;
    }

    private sealed class DockerHandler(Func<string, string, HttpResponseMessage> respond) : HttpMessageHandler {
        public List<(string Method, string Path)> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) {
            var method = request.Method.Method;
            var path = request.RequestUri!.PathAndQuery;
            Requests.Add((method, path));
            return Task.FromResult(respond(method, path));
        }
    }
}