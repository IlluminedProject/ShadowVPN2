using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities.Base;

namespace ShadowVPN2.Entities;

public class EntityClusterNode : IEntityId {
    /// <summary>
    ///     The unique identifier of the physical node (from LocalConfiguration)
    /// </summary>
    public required Guid NodeId { get; set; }

    /// <summary>
    ///     Node label
    /// </summary>
    public required string Name { get; set; }

    /// <summary>
    ///     Public DNS name of the node. A node without a domain is addressed by its observed public IP.
    /// </summary>
    public HostName? Domain { get; set; }

    /// <summary>
    ///     When true, this node only accepts incoming AWG mesh connections and does not initiate outbound handshakes to peers.
    /// </summary>
    public bool MeshListenerOnly { get; set; }

    /// <summary>
    ///     When true, this node serves only the web site/panel and does not run VPN proxy protocols or appear in VPN
    ///     subscriptions.
    /// </summary>
    public bool SiteOnly { get; set; }

    /// <summary>
    ///     Per-node LocalWarp overrides.
    /// </summary>
    public NodeWarpSettings? Warp { get; set; }

    /// <summary>
    ///     AmneziaWG public key for mesh networking (set when node completes join)
    /// </summary>
    public string? AwgPublicKey { get; set; }

    /// <summary>
    ///     Public self-signed node certificate used for RavenDB mesh TLS pinning.
    /// </summary>
    public string? CertificatePem { get; set; }

    /// <summary>
    ///     One-time secret for pending node join. Null after join completes.
    /// </summary>
    public Guid? JoinSecret { get; set; }

    /// <summary>
    ///     True after RavenDB server and database membership have been committed; JoinSecret remains until local commit acknowledgement.
    /// </summary>
    public bool JoinMembershipCommitted { get; set; }

    /// <summary>
    ///     Sequential number of the node
    /// </summary>
    public int Number {
        get => Id.EndsWith('|') ? 0 : int.Parse(Id.Split('/')[1]);
    }

    /// <summary>
    ///     AWG mesh IP derived from node number
    /// </summary>
    public string AwgMeshIp {
        get => $"100.64.0.{Number + 10}";
    }

    /// <summary>
    ///     Node ID
    /// </summary>
    public required string Id { get; init; }
}