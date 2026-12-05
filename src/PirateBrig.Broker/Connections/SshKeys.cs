using System.Security.Cryptography;
using System.Text;
using Renci.SshNet;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// The key pair of an SSH connection that the broker made itself (ADR 046). The private half is created here, goes straight into the connection's sealed
/// secret and is never returned, logged or shown; only the public half, which is not a secret, can be read back, derived from the sealed secret on demand.
/// </summary>
public static class SshKeys
{
    /// <summary>The public half of a key, in the forms a host needs.</summary>
    public sealed record PublicKey(string Algorithm, string Body, string Fingerprint)
    {
        /// <summary>The line for an <c>authorized_keys</c> file, with a comment naming the connection.</summary>
        public string AuthorizedKeysLine(string comment) => $"{Algorithm} {Body} {comment}";
    }

    /// <summary>A new ECDSA key on the P-256 curve as an OpenSSH-readable "EC PRIVATE KEY" PEM. Every SSH server accepts this type.</summary>
    public static byte[] GeneratePrivateKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return Encoding.ASCII.GetBytes(key.ExportECPrivateKeyPem());
    }

    /// <summary>
    /// The public key that belongs to a private key held in a connection's secret, or null when it is not a key this can read (a password, say). Nothing of
    /// the private key is in the result.
    /// </summary>
    public static PublicKey? PublicKeyOf(byte[] secret)
    {
        try
        {
            using var stream = new MemoryStream(secret, writable: false);
            var file = new PrivateKeyFile(stream);
            var algorithm = file.HostKeyAlgorithms.FirstOrDefault();
            if (algorithm is null || algorithm.Data.Length is 0 or > 4096) return null;
            var name = algorithm.Name;
            // ssh-rsa is the key type; the signature variants rsa-sha2-* name how it signs and are not a key type of their own.
            if (name.StartsWith("rsa-sha2-", StringComparison.Ordinal)) name = "ssh-rsa";
            var body = Convert.ToBase64String(algorithm.Data);
            var fingerprint = "SHA256:" + Convert.ToBase64String(SHA256.HashData(algorithm.Data)).TrimEnd('=');
            return new PublicKey(name, body, fingerprint);
        }
        catch (Exception e) when (e is Renci.SshNet.Common.SshException or InvalidOperationException or ArgumentException or FormatException or IOException or CryptographicException)
        {
            return null;
        }
    }
}
