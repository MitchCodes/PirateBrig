using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace PirateBrig.Broker.Connections;

/// <summary>The certificate check used when a connection stores its own certificate authority: the server must chain to exactly that CA, and its name must match. Nothing else is trusted.</summary>
internal static class TlsPin
{
    public static RemoteCertificateValidationCallback Callback(X509Certificate2 ca) => (_, cert, _, errors) =>
    {
        if (cert is null || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0 || (errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(ca);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        using var leaf = new X509Certificate2(cert);
        return chain.Build(leaf) && chain.ChainElements[^1].Certificate.Thumbprint == ca.Thumbprint;
    };
}
