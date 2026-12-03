using System.Text.Json;

namespace PirateBrig.Core;

/// <summary>Raised when a local settings file exists but cannot be used. The message never includes file content.</summary>
public sealed class LocalSettingsException(string file) : Exception($"The settings file '{file}' is not valid. Fix or remove it.");

/// <summary>Connection settings for the adapter and the administrative client: a pipe name and the expected broker identity. Nothing secret.</summary>
public sealed record LocalSettings(string PipeName, string? ExpectedBrokerSid, int ConnectTimeoutSeconds)
{
    /// <summary>
    /// Reads the file if it exists. A byte-order mark is tolerated because common Windows tools write one.
    /// A file that exists but is malformed is an error: the program stops instead of silently falling back to defaults,
    /// since a default could point it at a different broker than the administrator intended.
    /// </summary>
    /// <summary>Where the broker's Unix sockets live unless a settings file says otherwise.</summary>
    public const string DefaultSocketDirectory = "/run/piratebrig";

    /// <summary>A bare channel name means a pipe on Windows and the socket of that name in the default directory elsewhere.</summary>
    private static string Endpoint(string nameOrPath) =>
        OperatingSystem.IsWindows() || nameOrPath.StartsWith('/') ? nameOrPath : DefaultSocketDirectory + "/" + nameOrPath + ".sock";

    public static LocalSettings Load(string path, string defaultPipe)
    {
        if (!File.Exists(path)) return new LocalSettings(Endpoint(defaultPipe), null, 5);
        try
        {
            ReadOnlySpan<byte> bytes = File.ReadAllBytes(path);
            if (bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) bytes = bytes[3..];
            if (bytes.Length > 16 * 1024) throw new LocalSettingsException(Path.GetFileName(path));
            using var doc = JsonDocument.Parse(bytes.ToArray());
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new LocalSettingsException(Path.GetFileName(path));

            var pipe = defaultPipe; string? sid = null; var timeout = 5;
            foreach (var p in root.EnumerateObject())
            {
                switch (p.Name)
                {
                    case "pipeName" or "socketPath" when p.Value.ValueKind == JsonValueKind.String: pipe = p.Value.GetString()!; break;
                    case "expectedBrokerSid" or "expectedBrokerIdentity" when p.Value.ValueKind is JsonValueKind.String or JsonValueKind.Null: sid = p.Value.GetString(); break;
                    case "connectTimeoutSeconds" when p.Value.TryGetInt32(out var n) && n is >= 1 and <= 60: timeout = n; break;
                    // An unknown or mistyped key is rejected so that a typo cannot quietly leave a default in force.
                    default: throw new LocalSettingsException(Path.GetFileName(path));
                }
            }
            // A pipe name on Windows. Elsewhere an absolute socket path, with no relative segments.
            var isName = pipe.Length is > 0 and <= 128 && pipe.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');
            var isSocketPath = pipe.Length is > 1 and <= 100 && pipe[0] == '/' && !pipe.Contains("..", StringComparison.Ordinal) && pipe.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '/');
            if (OperatingSystem.IsWindows() ? !isName : !(isSocketPath || (isName && pipe == defaultPipe))) throw new LocalSettingsException(Path.GetFileName(path));
            if (sid is not null && !LocalIdentity.IsValid(sid)) throw new LocalSettingsException(Path.GetFileName(path));
            return new LocalSettings(Endpoint(pipe), sid, timeout);
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            throw new LocalSettingsException(Path.GetFileName(path));
        }
    }
}
