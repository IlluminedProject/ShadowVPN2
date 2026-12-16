using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Infrastructure.Extensions;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Infrastructure.Containers.Docker;
using ShadowVPN2.Infrastructure.Containers.Docker.Models;

namespace ShadowVPN2.Updater;

public sealed class ContainerUpdater(
    DockerApiClient docker,
    ILogger<ContainerUpdater> logger,
    IOptions<UpdaterOptions> options) {
    private const string RollbackName = "shadowvpn2-rollback";
    private const int StopTimeoutSeconds = 30;
    private const int RollbackStopTimeoutSeconds = 5;
    private const int HealthCheckIntervalSeconds = 2;
    private const int HealthCheckTimeoutMinutes = 3;
    private static readonly TimeSpan ImageCleanupTimeout = TimeSpan.FromSeconds(15);
    private readonly SemaphoreSlim _gate = new(1, 1);

    private string ContainerName => options.Value.ContainerName;

    public async Task<ContainerImageInfo> GetImageInfoAsync(CancellationToken cancellationToken) {
        logger.LogDebug("Inspecting application container {ContainerName}", ContainerName);
        var container = await docker.InspectAsync(ContainerName, cancellationToken) ??
                        throw new InvalidOperationException("The ShadowVPN2 container could not be found");
        var image = await docker.InspectImageAsync(container.Image, cancellationToken);
        var result = new ContainerImageInfo {
            ImageRepository = GetImageRepository(container.Config.Image),
            RepoDigests = image.RepoDigests,
            Os = image.Os,
            Architecture = image.Architecture,
            Variant = image.Variant,
            CreatedAt = image.CreatedAt
        };
        logger.LogDebug(
            "Inspected application container {ContainerName}: image {ImageId}, repository {Repository}, digests {RepoDigests}",
            ContainerName, container.Image, result.ImageRepository, string.Join(",", result.RepoDigests));
        return result;
    }

    public async Task PrepareAsync(string digest, CancellationToken cancellationToken) {
        if (!ImageDigest.IsValid(digest))
            throw new ArgumentException("A canonical sha256 image digest is required", nameof(digest));
        logger.LogInformation("Preparing image {ImageDigest} for container {ContainerName}", digest, ContainerName);
        var original = await docker.InspectAsync(ContainerName, cancellationToken) ??
                       await docker.InspectAsync(RollbackName, cancellationToken) ??
                       throw new InvalidOperationException("The ShadowVPN2 container could not be found");
        var repository = GetImageRepository(original.Config.Image);
        var image = $"{repository}@{digest}";
        logger.LogInformation("Pulling image {ImageReference}", image);
        var stopwatch = Stopwatch.StartNew();
        await docker.PullAsync(image, cancellationToken);
        logger.LogInformation("Prepared image {ImageReference} in {ElapsedMilliseconds} ms", image,
            stopwatch.ElapsedMilliseconds);
    }

    public async Task<bool> IsPreparedAsync(string digest, CancellationToken cancellationToken) {
        var original = await docker.InspectAsync(ContainerName, cancellationToken) ??
                       await docker.InspectAsync(RollbackName, cancellationToken) ??
                       throw new InvalidOperationException("The ShadowVPN2 container could not be found");
        var image = $"{GetImageRepository(original.Config.Image)}@{digest}";
        try {
            var inspected = await docker.InspectImageAsync(image, cancellationToken);
            return inspected.RepoDigests.Contains(image, StringComparer.Ordinal);
        }
        catch (InvalidOperationException) {
            return false;
        }
    }

    public async Task UpdateAsync(string digest, CancellationToken cancellationToken) {
        logger.LogInformation("Container update started for {ContainerName}, digest {ImageDigest}",
            ContainerName, digest);
        await _gate.WaitAsync(cancellationToken);
        try {
            var repository = await UpdateCoreAsync(digest, cancellationToken);
            await PruneImagesAsync(repository, cancellationToken);
        }
        finally { _gate.Release(); }
    }

    private async Task<string> UpdateCoreAsync(string digest, CancellationToken token) {
        if (!ImageDigest.IsValid(digest))
            throw new ArgumentException("A canonical sha256 image digest is required", nameof(digest));
        var rollback = await docker.InspectAsync(RollbackName, token);
        var original = await docker.InspectAsync(ContainerName, token);
        var source = original ?? rollback ??
            throw new InvalidOperationException("ShadowVPN2 container is missing and no rollback container exists");
        var repository = GetImageRepository(source.Config.Image);
        var image = $"{repository}@{digest}";
        logger.LogInformation(
            "Updating container {ContainerName} to {ImageReference}; rollback present: {RollbackPresent}",
            ContainerName, image, rollback is not null);
        if (rollback is not null) {
            logger.LogWarning("Restoring previous container {ContainerId} before retrying update", rollback.Id);
            if (original is not null) await RemoveAsync(original.Id, token);
            await docker.PostActionAsync(rollback.Id, $"rename?name={Uri.EscapeDataString(ContainerName)}", null,
                token);
            await docker.PostActionAsync(rollback.Id, "start", null, token);
            original = await docker.InspectAsync(ContainerName, token) ??
                       throw new InvalidOperationException(
                           "ShadowVPN2 container is missing and no rollback container exists");
        }

        original ??= source;
        if (original.Config.Labels?.TryGetValue("com.docker.compose.service", out var service) != true ||
            service != "shadowvpn2")
            throw new InvalidOperationException("Target container is not the ShadowVPN2 Compose service");
        if (original.State.Running && original.State.Health?.Status == "healthy" &&
            (original.Config.Image == image ||
             original.Image == await docker.InspectImageAsync(image, token).Then(inspected => inspected.Id))) {
            logger.LogInformation("Container {ContainerName} is already healthy at {ImageReference}", ContainerName,
                image);
            return repository;
        }

        var oldId = original.Id;
        string? candidateId = null;
        var moved = false;
        try {
            logger.LogInformation("Stopping current container {ContainerId}", oldId);
            await docker.PostActionAsync(oldId, $"stop?t={StopTimeoutSeconds}", null, token);
            logger.LogInformation("Moving current container to rollback name {RollbackName}", RollbackName);
            await docker.PostActionAsync(oldId, $"rename?name={RollbackName}", null, token);
            moved = true;

            var createRequest = new DockerCreateRequest {
                Image = image,
                Env = original.Config.Env,
                Healthcheck = original.Config.Healthcheck,
                HostConfig = new DockerCreateHostConfig {
                    Name = original.HostConfig.RestartPolicy.Name,
                    NetworkMode = original.HostConfig.NetworkMode,
                    Privileged = original.HostConfig.Privileged,
                    CapAdd = original.HostConfig.CapAdd,
                    CapDrop = original.HostConfig.CapDrop,
                    Devices = original.HostConfig.Devices,
                    Binds = original.HostConfig.Binds,
                    PortBindings = original.HostConfig.PortBindings,
                    PublishAllPorts = original.HostConfig.PublishAllPorts,
                    Dns = original.HostConfig.Dns,
                    DnsSearch = original.HostConfig.DnsSearch,
                    ExtraHosts = original.HostConfig.ExtraHosts,
                    PidMode = original.HostConfig.PidMode,
                    IpcMode = original.HostConfig.IpcMode,
                    UtsMode = original.HostConfig.UtsMode,
                    Init = original.HostConfig.Init,
                    SecurityOpt = original.HostConfig.SecurityOpt,
                    MaximumRetryCount = 0
                },
                Labels = original.Config.Labels
            };

            logger.LogInformation("Creating candidate container from {ImageReference}", image);
            var created = await docker.CreateContainerAsync(
                $"containers/create?name={Uri.EscapeDataString(ContainerName)}", createRequest, token);
            candidateId = created.Id;
            logger.LogInformation("Starting candidate container {ContainerId}", candidateId);
            await docker.PostActionAsync(candidateId, "start", null, token);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromMinutes(HealthCheckTimeoutMinutes));
            while (true) {
                var state = await docker.InspectAsync(candidateId, timeout.Token) ??
                            throw new InvalidOperationException("Updated container disappeared");
                var health = state.State.Health?.Status;
                logger.LogDebug("Candidate container {ContainerId} state: running {Running}, health {Health}",
                    candidateId, state.State.Running, health);
                if (!state.State.Running)
                    throw new InvalidOperationException("Updated ShadowVPN2 container stopped before becoming healthy");
                if (IsHealthy(state, image)) break;
                if (health == "unhealthy")
                    throw new InvalidOperationException("Updated ShadowVPN2 container reported unhealthy");
                await Task.Delay(TimeSpan.FromSeconds(HealthCheckIntervalSeconds), timeout.Token);
            }

            logger.LogInformation("Candidate container {ContainerId} is healthy; restoring restart policy",
                candidateId);
            await docker.PostActionAsync(candidateId, "update", original.HostConfig.RestartPolicy, token);
        }
        catch (Exception exception) {
            try {
                if (candidateId is not null) await RemoveAsync(candidateId, CancellationToken.None);
                else {
                    var candidate = await docker.InspectAsync(ContainerName, CancellationToken.None);
                    if (candidate is not null && candidate.Id != oldId)
                        await RemoveAsync(candidate.Id, CancellationToken.None);
                }

                if (moved)
                    await docker.PostActionAsync(oldId, $"rename?name={Uri.EscapeDataString(ContainerName)}", null,
                        CancellationToken.None);
                await docker.PostActionAsync(oldId, "start", null, CancellationToken.None);
            }
            catch (Exception rollbackException) {
                logger.LogError(exception, "Container update failed before rollback could complete");
                logger.LogError(rollbackException, "Could not restore the previous container after an update failure");
            }

            throw;
        }

        try { await RemoveAsync(RollbackName, token); }
        catch (Exception exception) {
            logger.LogWarning(exception, "Updated container is healthy but rollback container cleanup failed");
        }

        logger.LogInformation("Container updated to {ImageDigest}", digest);
        return repository;
    }

    private async Task PruneImagesAsync(string applicationRepository, CancellationToken token) {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(ImageCleanupTimeout);
        var cleanupToken = deadline.Token;
        try {
            var settings = options.Value;
            var updaterReference = settings.ImageReference;
            if (string.IsNullOrWhiteSpace(updaterReference))
                updaterReference = await docker.InspectAsync(settings.SelfContainerName, cleanupToken)
                    .Then(container => container?.Config.Image);
            var updaterRepository = TryGetImageRepository(updaterReference);
            var images = await docker.ListImagesAsync(cleanupToken);
            var usedIds = await docker.ListContainersAsync(cleanupToken)
                .Then(containers =>
                    containers.Select(container => container.ImageId).ToHashSet(StringComparer.Ordinal));

            foreach (var image in images) {
                if (!ImageDigest.IsValid(image.Id) || usedIds.Contains(image.Id) ||
                    !IsProjectImage(image, applicationRepository, updaterRepository)) continue;

                try {
                    await docker.RemoveImageAsync(image.Id, cleanupToken);
                }
                catch (HttpRequestException exception) when (exception.StatusCode == HttpStatusCode.Conflict) {
                    logger.LogDebug(exception, "Docker retained image {ImageId}", image.Id);
                }
                catch (HttpRequestException exception) {
                    logger.LogWarning(exception, "Could not remove unused image {ImageId}", image.Id);
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception exception) {
            logger.LogWarning(exception, "Could not finish unused image cleanup after successful update");
        }
    }

    private static bool IsProjectImage(DockerImageSummary image, string applicationRepository,
        string? updaterRepository) {
        var hasReference = false;
        foreach (var reference in (image.RepoTags ?? []).Concat(image.RepoDigests ?? [])) {
            if (reference is "<none>:<none>" or "<none>@<none>") continue;
            hasReference = true;
            var repository = TryGetImageRepository(reference);
            if (repository != applicationRepository && (updaterRepository is null || repository != updaterRepository))
                return false;
        }

        // A replaced tag can leave an image with no repository reference at all.
        return hasReference ||
               (image.Labels?.TryGetValue("org.opencontainers.image.source", out var source) == true &&
                string.Equals(source, "https://github.com/IlluminedProject/ShadowVPN2",
                    StringComparison.OrdinalIgnoreCase));
    }

    private async Task RemoveAsync(string id, CancellationToken token) {
        var container = await docker.InspectAsync(id, token);
        if (container is null) return;
        if (container.State.Running)
            await docker.PostActionAsync(container.Id, $"stop?t={RollbackStopTimeoutSeconds}", null, token);
        await docker.RemoveAsync(container.Id, token);
    }

    private static bool IsHealthy(DockerContainer container, string image) =>
        container.State.Running &&
        container.State.Health?.Status == "healthy" &&
        container.Config.Image == image;

    private static string GetImageRepository(string reference) {
        return TryGetImageRepository(reference) ??
               throw new InvalidOperationException(
                   "Cannot determine image repository from a container started by image ID");
    }

    private static string? TryGetImageRepository(string? reference) {
        if (string.IsNullOrWhiteSpace(reference) ||
            reference.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) ||
            (reference.Length == 64 && reference.All(Uri.IsHexDigit))) return null;

        var atIndex = reference.IndexOf('@');
        if (atIndex >= 0) reference = reference[..atIndex];
        var tagIndex = reference.LastIndexOf(':');
        return tagIndex > reference.LastIndexOf('/') ? reference[..tagIndex] : reference;
    }
}