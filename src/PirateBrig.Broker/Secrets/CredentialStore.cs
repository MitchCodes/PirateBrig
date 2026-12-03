using System.Runtime.Versioning;
using System.Security.Cryptography;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;

namespace PirateBrig.Broker.Secrets;

/// <summary>At-rest protection for secret blobs. The default binds to the broker's Windows identity through DPAPI.</summary>
public interface ISecretProtector
{
    string BackendName { get; }
    byte[] Protect(byte[] plaintext);
    byte[] Unprotect(byte[] protectedData);
}

/// <summary>
/// DPAPI CurrentUser scope under the broker's service identity. This does not protect against code running as that
/// identity or against a host administrator. A copied blob is not a portable backup.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiProtector(byte[]? entropy = null) : ISecretProtector
{
    public static readonly byte[] DefaultEntropy = "piratebrig-broker/credential/v1"u8.ToArray();
    /// <summary>What blobs written before the rename (ADR 032) were sealed with. Only the migration reads with this.</summary>
    public static readonly byte[] LegacyEntropy = "homelab-broker/credential/v1"u8.ToArray();
    private readonly byte[] _entropy = entropy ?? DefaultEntropy;
    public string BackendName => "dpapi-current-user";
    public byte[] Protect(byte[] plaintext) => ProtectedData.Protect(plaintext, _entropy, DataProtectionScope.CurrentUser);
    public byte[] Unprotect(byte[] protectedData) => ProtectedData.Unprotect(protectedData, _entropy, DataProtectionScope.CurrentUser);
}

/// <summary>
/// Protection for a broker that does not run on Windows. Secrets are sealed with AES-256-GCM under a random key kept
/// in a file that only the broker account may read, outside the data directory.
///
/// This protects against other accounts on the machine and against a leaked database or data-directory copy. It
/// does not protect against root, against code running as the broker account, or against a backup that holds both
/// the key file and the data. If the key file is lost, every stored credential is lost with it.
/// </summary>
public sealed class AesGcmFileKeyProtector : ISecretProtector
{
    private const byte Version = 1;
    private const int NonceBytes = 12, TagBytes = 16;
    public static readonly byte[] DefaultLabel = "piratebrig-broker/credential/v1"u8.ToArray();
    /// <summary>What blobs written before the rename (ADR 032) were sealed with. Only the migration reads with this.</summary>
    public static readonly byte[] LegacyLabel = "homelab-broker/credential/v1"u8.ToArray();
    private readonly byte[] _label;
    private readonly byte[] _key;

    public string BackendName => "aes-gcm-key-file";

    public AesGcmFileKeyProtector(string keyFile, byte[]? label = null, bool createIfMissing = true)
    {
        _label = label ?? DefaultLabel;
        if (OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("the key-file protector is for non-Windows hosts; Windows uses DPAPI");
        var directory = Path.GetDirectoryName(keyFile) ?? throw new InvalidOperationException("key file has no directory");
        const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if (!Directory.Exists(directory)) Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        if (!File.Exists(keyFile) && !createIfMissing) throw new FileNotFoundException("the credential key file does not exist");
        if (!File.Exists(keyFile))
        {
            // Created exclusively and private from the first byte.
            using var created = new FileStream(keyFile, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
            created.Write(RandomNumberGenerator.GetBytes(32));
        }
        // Fail closed: a key that other accounts can read, or a directory they can enter or change, is not a secret.
        if ((File.GetUnixFileMode(keyFile) & Others) != 0) throw new InvalidOperationException("the credential key file is accessible to group or others");
        if ((File.GetUnixFileMode(directory) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0) throw new InvalidOperationException("the credential key directory is writable by group or others");
        _key = File.ReadAllBytes(keyFile);
        if (_key.Length != 32) throw new InvalidOperationException("the credential key file is not a 32-byte key");
    }

    public byte[] Protect(byte[] plaintext)
    {
        var blob = new byte[1 + NonceBytes + TagBytes + plaintext.Length];
        blob[0] = Version;
        var nonce = blob.AsSpan(1, NonceBytes);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_key, TagBytes);
        aes.Encrypt(nonce, plaintext, blob.AsSpan(1 + NonceBytes + TagBytes), blob.AsSpan(1 + NonceBytes, TagBytes), _label);
        return blob;
    }

    public byte[] Unprotect(byte[] protectedData)
    {
        if (protectedData.Length < 1 + NonceBytes + TagBytes || protectedData[0] != Version) throw new CryptographicException("unrecognized credential blob");
        var plaintext = new byte[protectedData.Length - 1 - NonceBytes - TagBytes];
        using var aes = new AesGcm(_key, TagBytes);
        // Throws when the blob was altered or sealed under a different key.
        aes.Decrypt(protectedData.AsSpan(1, NonceBytes), protectedData.AsSpan(1 + NonceBytes + TagBytes), protectedData.AsSpan(1 + NonceBytes, TagBytes), plaintext, _label);
        return plaintext;
    }
}

public sealed record CredentialStatus(string Reference, string Backend, string Kind, string Status, long Generation, DateTimeOffset CreatedAt, DateTimeOffset? RotatedAt, DateTimeOffset? ExpiresAt);

/// <summary>
/// Internal broker interface. Never exposed as a tool on any agent-facing surface. Resolution happens only after
/// authorization, for the exact endpoint and purpose bound by an administrator; there is no fallback to a broader credential.
/// </summary>
public interface ICredentialProvider
{
    CredentialLease Resolve(string endpointId, string purpose);
    long GenerationFor(string endpointId, string purpose);
}

public sealed class CredentialStore : ICredentialProvider
{
    private readonly Database _db;
    private readonly ISecretProtector _protector;
    private readonly InventoryStore _inventory;
    private readonly Redactor _redactor;
    private readonly TimeProvider _clock;
    private readonly string _dir;

    public CredentialStore(Database db, ISecretProtector protector, InventoryStore inventory, Redactor redactor, TimeProvider clock, string dataDirectory)
    {
        _db = db; _protector = protector; _inventory = inventory; _redactor = redactor; _clock = clock;
        _dir = Path.Combine(dataDirectory, "credentials");
        Directory.CreateDirectory(_dir);
    }

    private string BlobPath(string reference, long generation) =>
        Path.Combine(_dir, $"{reference}.{generation.ToString(System.Globalization.CultureInfo.InvariantCulture)}.bin");

    public IReadOnlySet<string> References() =>
        _db.Read(db => db.Query("SELECT ref FROM credentials", r => r.GetString(0))).ToHashSet(StringComparer.Ordinal);

    public IReadOnlyList<CredentialStatus> List() =>
        _db.Read(db => db.Query("SELECT ref, backend, kind, status, generation, created_at, rotated_at, expires_at FROM credentials ORDER BY ref",
            r => new CredentialStatus(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetInt64(4), r.Time(5), r.TimeOrNull(6), r.TimeOrNull(7))));

    /// <summary>Administrative channel only. The secret is encrypted before anything is recorded, and the plaintext buffer is cleared.</summary>
    public void Register(string reference, string kind, string username, byte[] secret, DateTimeOffset? expiresAt)
    {
        try
        {
            if (!Check.IsId(reference) || !Vocab.CredentialKinds.Contains(kind) || secret.Length is 0 or > 16 * 1024) throw ToolException.Invalid("credential");
            if (username.Length > 128 || username.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '@'))) throw ToolException.Invalid("username");
            var blob = _protector.Protect(secret);
            _db.Write(db =>
            {
                var existing = db.Scalar<long?>("SELECT generation FROM credentials WHERE ref=$r", ("$r", reference));
                var generation = (existing ?? 0) + 1;
                WriteBlob(BlobPath(reference, generation), blob);
                var now = _clock.GetUtcNow().Iso();
                if (existing is null)
                    db.Exec("INSERT INTO credentials(ref, backend, kind, username, status, generation, created_at, expires_at) VALUES ($r,$b,$k,$u,'active',$g,$t,$x)",
                        ("$r", reference), ("$b", _protector.BackendName), ("$k", kind), ("$u", username), ("$g", generation), ("$t", now), ("$x", expiresAt?.Iso()));
                else
                    db.Exec("UPDATE credentials SET backend=$b, kind=$k, username=$u, status='active', generation=$g, rotated_at=$t, expires_at=$x WHERE ref=$r",
                        ("$r", reference), ("$b", _protector.BackendName), ("$k", kind), ("$u", username), ("$g", generation), ("$t", now), ("$x", expiresAt?.Iso()));
                InventoryStore.Bump(db, "credential_generation");
                if (existing is not null) TryDelete(BlobPath(reference, existing.Value));
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>Denies new leases immediately and removes the encrypted material. History keeps the tombstoned reference.</summary>
    public void Revoke(string reference) => _db.Write(db =>
    {
        var generation = db.Scalar<long?>("SELECT generation FROM credentials WHERE ref=$r", ("$r", reference)) ?? throw new ToolException(ErrorCodes.NotFound);
        db.Exec("UPDATE credentials SET status='revoked', rotated_at=$t WHERE ref=$r", ("$t", _clock.GetUtcNow().Iso()), ("$r", reference));
        InventoryStore.Bump(db, "credential_generation");
        TryDelete(BlobPath(reference, generation));
    });

    public long GenerationFor(string endpointId, string purpose)
    {
        var reference = _inventory.GetBindingRef(endpointId, purpose);
        if (reference is null) return 0;
        return _db.Read(db => db.Scalar<long?>("SELECT generation FROM credentials WHERE ref=$r AND status='active'", ("$r", reference)) ?? 0);
    }

    public CredentialLease Resolve(string endpointId, string purpose)
    {
        var reference = _inventory.GetBindingRef(endpointId, purpose) ?? throw new ToolException(ErrorCodes.CredentialUnavailable);
        var row = _db.Read(db => db.One("SELECT kind, username, status, generation, expires_at FROM credentials WHERE ref=$r",
            r => new { Kind = r.GetString(0), Username = r.GetString(1), Status = r.GetString(2), Generation = r.GetInt64(3), Expires = r.TimeOrNull(4) }, ("$r", reference)))
            ?? throw new ToolException(ErrorCodes.CredentialUnavailable);
        if (row.Status != "active") throw new ToolException(ErrorCodes.CredentialUnavailable);
        var now = _clock.GetUtcNow();
        if (row.Expires is { } exp && exp <= now) throw new ToolException(ErrorCodes.CredentialExpired);

        byte[] material;
        try
        {
            material = _protector.Unprotect(File.ReadAllBytes(BlobPath(reference, row.Generation)));
        }
        catch (Exception e) when (e is IOException or CryptographicException or UnauthorizedAccessException)
        {
            // Missing profile, wrong identity or damaged blob: fail closed with no detail.
            throw new ToolException(ErrorCodes.CredentialUnavailable);
        }

        // Anything this secret could leak into is scrubbed from now on.
        if (row.Kind != "ssh-private-key" || material.Length <= 16 * 1024)
            _redactor.RegisterSecret(System.Text.Encoding.UTF8.GetString(material));
        return new CredentialLease(reference, row.Kind, row.Username, material, endpointId, purpose, row.Generation, now.AddMinutes(5));
    }

    private static void WriteBlob(string path, byte[] blob)
    {
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, blob);
        File.Move(tmp, path, overwrite: true);
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
