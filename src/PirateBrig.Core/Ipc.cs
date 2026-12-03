using System.Buffers.Binary;
using System.Text.Json;

namespace PirateBrig.Core;

/// <summary>Internal broker IPC envelope. This is not an MCP transport; identity never travels in these messages.</summary>
/// <param name="Session">Administrative session token. Only the admin channel accepts one; it is never an identity claim.</param>
/// <param name="ClientToken">Bearer token of a remote AI client. Only the gateway endpoint accepts one, and only from the gateway's own identity.</param>
public sealed record IpcRequest(string RequestId, string Method, JsonElement Params, string? Session = null, string? ClientToken = null);

public sealed record IpcResponse(string RequestId, bool Ok, JsonElement? Result = null, ToolError? Error = null);

public static class IpcMethods
{
    public const string ToolsList = "tools.list";
    public const string ToolsCall = "tools.call";
    public const string Ping = "ping";
}

public static class IpcNames
{
    public const string DefaultAgentPipe = "piratebrig-broker-agent";
    public const string DefaultAdminPipe = "piratebrig-broker-admin";
}

/// <summary>Length-prefixed JSON frames: 4-byte little-endian length, then UTF-8 JSON.</summary>
public static class IpcFraming
{
    public const int MaxFrameBytes = 1024 * 1024;

    public static async Task WriteAsync<T>(Stream stream, T message, CancellationToken ct)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(message, StrictJson.Output);
        if (payload.Length > MaxFrameBytes) throw new ToolException(ErrorCodes.ResponseRejected);
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Returns null on a clean end of stream before a header.</summary>
    public static async Task<byte[]?> ReadFrameAsync(Stream stream, CancellationToken ct, int maxBytes = MaxFrameBytes)
    {
        var header = new byte[4];
        var read = await ReadFullyAsync(stream, header, ct).ConfigureAwait(false);
        if (read == 0) return null;
        if (read != 4) throw new InvalidDataException("truncated frame header");
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > maxBytes) throw new InvalidDataException("frame length out of bounds");
        var payload = new byte[length];
        if (await ReadFullyAsync(stream, payload, ct).ConfigureAwait(false) != length)
            throw new InvalidDataException("truncated frame");
        return payload;
    }

    public static async Task<T?> ReadAsync<T>(Stream stream, CancellationToken ct) where T : class
    {
        var frame = await ReadFrameAsync(stream, ct).ConfigureAwait(false);
        if (frame is null) return null;
        using var doc = StrictJson.ParseDocument(frame);
        return doc.RootElement.Deserialize<T>(StrictJson.Input) ?? throw new InvalidDataException("null frame");
    }

    private static async Task<int> ReadFullyAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(total), ct).ConfigureAwait(false);
            if (n == 0) break;
            total += n;
        }
        return total;
    }
}
