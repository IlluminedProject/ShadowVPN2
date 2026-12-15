using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ShadowVPN2.Data.Cluster;
using ShadowVPN2.Data.Routing;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class WarpScoutMeshClientTests {
    [Fact]
    public void Peer_certificate_must_match_a_trusted_pin() {
        using var trusted = CreateCertificate();
        using var foreign = CreateCertificate();
        var peers = new[] { new NodeCertificateTrust(Guid.NewGuid(), "100.64.0.12", trusted.ExportCertificatePem()) };

        Assert.True(WarpScoutMeshClient.IsTrustedPeerCertificate(trusted, peers));
        Assert.False(WarpScoutMeshClient.IsTrustedPeerCertificate(foreign, peers));
        Assert.False(WarpScoutMeshClient.IsTrustedPeerCertificate(null, peers));
    }

    private static X509Certificate2 CreateCertificate() {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=mesh-peer", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddMinutes(5));
        return X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
    }
}