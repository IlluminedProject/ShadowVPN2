using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public sealed class SocksInboundConfig : InboundConfig, IRuntimeManagedInbound {
    [JsonPropertyName("users")] public List<SocksUserConfig> Users { get; set; } = [];

    IReadOnlySet<string> IRuntimeManagedConfig.RuntimeManagedProperties { get; } =
        new HashSet<string>(StringComparer.Ordinal) { "users" };

    IReadOnlyList<RuntimeUserDto> IRuntimeManagedInbound.RuntimeUsers {
        get => Users.Select(user => new RuntimeUserDto {
            Username = user.Username,
            Password = user.Password
        }).ToList();
    }
}