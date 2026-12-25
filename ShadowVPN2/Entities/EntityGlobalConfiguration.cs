using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Entities.Auth;
using ShadowVPN2.Entities.Base;
using ShadowVPN2.Entities.Routing;

namespace ShadowVPN2.Entities;

public class EntityGlobalConfiguration : IEntityId {
    public const string ConfigurationDocumentId = "GlobalConfiguration";
    public HostName? GlobalDomain { get; set; }
    public HostName? MainDomain { get; set; }
    public bool SelfRegistrationEnabled { get; set; } = true;
    public List<AuthProvider> Providers { get; set; } = new();
    public List<ProtocolGlobalSettings> Protocols { get; set; } = new();
    public List<TransportSettings> Transports { get; set; } = new();
    public AwgGlobalSettings AwgSettings { get; set; } = AwgGlobalSettings.CreateForCluster();
    public AcmeSettings AcmeSettings { get; set; } = new();
    public PublicSiteSettings PublicSite { get; set; } = new();
    public string PanelPath { get; set; } = "/panel";
    [Newtonsoft.Json.JsonConverter(typeof(Data.Routing.RouterTransitionJsonConverter))]
    public RouterConfiguration Router { get; set; } = new();
    public EntityRouterConfiguration RouterSecrets { get; set; } = new();
    public string Id { get; init; } = ConfigurationDocumentId;
}