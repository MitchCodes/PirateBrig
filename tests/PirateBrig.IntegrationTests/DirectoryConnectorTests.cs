using System.Diagnostics;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>The directory connector (ADR 029): path rules, links, the broker's own folders and the file operations, over the real pipes.</summary>
public class DirectoryConnectorTests : IDisposable
{
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Conn = "files";
    private readonly string _work = Path.Combine(Path.GetTempPath(), "piratebrig-dirtests", Guid.NewGuid().ToString("N"));
    private string Root => Path.Combine(_work, "root");
    private string Outside => Path.Combine(_work, "outside");

    public DirectoryConnectorTests()
    {
        Directory.CreateDirectory(Path.Combine(Root, "docs"));
        Directory.CreateDirectory(Path.Combine(Root, "private"));
        Directory.CreateDirectory(Outside);
        File.WriteAllText(Path.Combine(Root, "docs", "a.txt"), "alpha");
        File.WriteAllText(Path.Combine(Root, "docs", "b.txt"), "beta");
        File.WriteAllText(Path.Combine(Root, "private", "key.txt"), "hidden");
        File.WriteAllText(Path.Combine(Root, "top.txt"), "top");
        File.WriteAllText(Path.Combine(Outside, "secret.txt"), "outside secret");
    }

    public void Dispose()
    {
        try { Directory.Delete(_work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private async Task<TestBroker> ArrangeAsync(string[]? allow = null, string[]? deny = null, string? root = null, string? dataDirectory = null, int maxReadBytes = DirectoryConnector.DefaultMaxReadBytes, bool allowAll = true, string operation = "*")
    {
        // The corpus tests send many refused requests in a row; the per-minute limit on refusals is not what they test.
        var b = new TestBroker(o => o.DenialsPerMinute = 1000, dataDirectory: dataDirectory);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = Conn, type = "directory", name = "Files", config = new { root = root ?? Root, allow = allow ?? ["docs/**"], deny = deny ?? ["private/**"], maxReadBytes } });
        Assert.True(created.Ok, created.Error?.Code);
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = Conn, enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Conn, operation, mode = "allow", allowAll, hours = (double?)null })).Ok);
        return b;
    }

    private static async Task<(string? Code, JsonElement? Data)> Run(TestBroker b, string tool, object args)
    {
        var r = await b.CallAsync(tool, JsonSerializer.Serialize(args, StrictJson.Output));
        return r.Ok ? (null, r.Result!.Value.GetProperty("data")) : (r.Error!.Code, null);
    }

    private static async Task<JsonElement> Ok(TestBroker b, string tool, object args)
    {
        var (code, data) = await Run(b, tool, args);
        Assert.True(code is null, $"{tool}: {code}");
        return data!.Value;
    }

    private static bool MakeLink(string link, string target)
    {
        try
        {
            if (!OperatingSystem.IsWindows()) { Directory.CreateSymbolicLink(link, target); return true; }
            using var p = Process.Start(new ProcessStartInfo("cmd.exe") { ArgumentList = { "/c", "mklink", "/J", link, target }, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
            p.WaitForExit(10000);
            return p.ExitCode == 0 && Directory.Exists(link);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or PlatformNotSupportedException or System.ComponentModel.Win32Exception) { return false; }
    }

    // ---------- rules ----------

    [Fact]
    public async Task Allowed_paths_run_other_paths_wait_for_a_human_and_denied_paths_are_refused_even_with_allow_all()
    {
        await using var b = await ArrangeAsync(allowAll: false);
        var read = await Ok(b, "directory_read", new { connection = Conn, path = "docs/a.txt" });
        Assert.Equal("done", read.GetProperty("status").GetString());
        Assert.Equal("alpha", read.GetProperty("result").GetProperty("content").GetString());
        // Not on the allow list: asks.
        Assert.Equal("approval_required", (await Ok(b, "directory_read", new { connection = Conn, path = "top.txt" })).GetProperty("status").GetString());
        // On the deny list: refused, and asking a human is refused as well.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_read", new { connection = Conn, path = "private/key.txt" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "approval_request", new { connection = Conn, operation = "read", arguments = new { path = "private/key.txt" }, reason = "please" })).Code);
    }

    [Fact]
    public async Task Deny_beats_allow_all_and_hides_names_from_listings()
    {
        await using var b = await ArrangeAsync();
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_read", new { connection = Conn, path = "private/key.txt" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_list", new { connection = Conn, path = "private" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_create", new { connection = Conn, path = "private/new.txt", content = "x" })).Code);
        // Renaming a permitted file into a denied place is refused too.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_rename", new { connection = Conn, from = "docs/a.txt", to = "private/a.txt" })).Code);
        var names = (await Ok(b, "directory_list", new { connection = Conn })).GetProperty("result").GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToArray();
        Assert.Contains("docs", names);
        Assert.Contains("top.txt", names);
        Assert.DoesNotContain("private", names);
        Assert.False(File.Exists(Path.Combine(Root, "private", "new.txt")));
        Assert.True(File.Exists(Path.Combine(Root, "docs", "a.txt")));
    }

    [Fact]
    public async Task Every_way_of_leaving_the_root_or_naming_a_different_file_is_invalid()
    {
        await using var b = await ArrangeAsync();
        string[] bad =
        [
            "../outside/secret.txt", "docs/../../outside/secret.txt", "docs/../top.txt", "/etc/passwd", "/top.txt", "C:/Windows/win.ini", "C:\\Windows\\win.ini", "docs\\a.txt", "..\\outside\\secret.txt",
            "docs/./a.txt", "docs//a.txt", "docs/", "top.txt:stream", "docs/a.txt::$DATA", "NUL", "docs/con.txt", "docs/COM1", ".git/config", ".GIT/HEAD", "docs/.git/hooks/pre-commit", "PROGRA~1", "docs/a.txt.", "docs/a.txt ", " docs", "docs/*.txt", "docs/a?.txt",
            "docs/a\"b", "docs/a|b", "docs/a<b", "docs/a\u0000b", "docs/a\nb", "docs/a\u007fb", string.Join("/", Enumerable.Repeat("d", DirectoryConnector.MaxDepth + 1)), new string('a', 300), "docs/" + new string('a', 600),
        ];
        foreach (var path in bad)
        {
            var (code, _) = await Run(b, "directory_read", new { connection = Conn, path });
            Assert.True(code == ErrorCodes.InvalidArgument, $"'{path.Replace("\0", "\\0", StringComparison.Ordinal)}' gave {code ?? "success"}");
        }
        Assert.True(File.Exists(Path.Combine(Outside, "secret.txt")));
    }

    [Fact]
    public async Task A_link_inside_the_root_cannot_lead_outside_it()
    {
        var link = Path.Combine(Root, "docs", "shortcut");
        if (!MakeLink(link, Outside)) { Assert.Skip("links cannot be created in this environment"); return; }
        await using var b = await ArrangeAsync();
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_read", new { connection = Conn, path = "docs/shortcut/secret.txt" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_list", new { connection = Conn, path = "docs/shortcut" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_create", new { connection = Conn, path = "docs/shortcut/planted.txt", content = "x" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_delete", new { connection = Conn, path = "docs/shortcut/secret.txt" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_rename", new { connection = Conn, from = "docs/a.txt", to = "docs/shortcut/a.txt" })).Code);
        var names = (await Ok(b, "directory_list", new { connection = Conn, path = "docs" })).GetProperty("result").GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToArray();
        Assert.DoesNotContain("shortcut", names);
        Assert.True(File.Exists(Path.Combine(Outside, "secret.txt")));
        Assert.False(File.Exists(Path.Combine(Outside, "planted.txt")));
        // Remove the link itself, not what it points at, before the folder is cleaned up.
        Directory.Delete(link);
    }

    [Fact]
    public async Task The_brokers_own_folder_is_refused_even_when_it_is_inside_the_root()
    {
        var data = Path.Combine(Root, "broker-data");
        await using var b = await ArrangeAsync(dataDirectory: data, allow: ["**"], deny: []);
        var inside = Directory.GetFiles(data).Select(Path.GetFileName).First()!;
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_read", new { connection = Conn, path = "broker-data/" + inside })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_list", new { connection = Conn, path = "broker-data" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_create", new { connection = Conn, path = "broker-data/x.txt", content = "x" })).Code);
        var names = (await Ok(b, "directory_list", new { connection = Conn })).GetProperty("result").GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToArray();
        Assert.DoesNotContain("broker-data", names);
        Assert.Contains("top.txt", names);
    }

    [Fact]
    public async Task Agent_token_files_are_refused_and_hidden_wherever_they_are()
    {
        File.WriteAllText(Path.Combine(Root, "docs", "claude-code.token"), "pbt_not_a_real_token");
        await using var b = await ArrangeAsync();
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_read", new { connection = Conn, path = "docs/claude-code.token" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_overwrite", new { connection = Conn, path = "docs/claude-code.token", content = "x" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "directory_read", new { connection = Conn, path = "docs/CLAUDE-CODE.TOKEN" })).Code);
        var names = (await Ok(b, "directory_list", new { connection = Conn, path = "docs" })).GetProperty("result").GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToArray();
        Assert.DoesNotContain("claude-code.token", names);
    }

    // ---------- operations ----------

    [Fact]
    public async Task Create_overwrite_rename_and_delete_change_only_what_was_asked()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Ok(b, "directory_create", new { connection = Conn, path = "docs/new.txt", content = "héllo\nworld" })).GetProperty("result").GetProperty("created").GetBoolean());
        Assert.Equal("héllo\nworld", File.ReadAllText(Path.Combine(Root, "docs", "new.txt")));
        // Creating over something that exists fails and keeps it.
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Run(b, "directory_create", new { connection = Conn, path = "docs/a.txt", content = "clobber" })).Code);
        Assert.Equal("alpha", File.ReadAllText(Path.Combine(Root, "docs", "a.txt")));
        // A missing parent is not created.
        Assert.Equal(ErrorCodes.NotFound, (await Run(b, "directory_create", new { connection = Conn, path = "docs/missing/x.txt", content = "x" })).Code);

        Assert.True((await Ok(b, "directory_overwrite", new { connection = Conn, path = "docs/a.txt", content = "replaced" })).GetProperty("result").GetProperty("overwritten").GetBoolean());
        Assert.Equal("replaced", File.ReadAllText(Path.Combine(Root, "docs", "a.txt")));
        Assert.Empty(Directory.GetFiles(Path.Combine(Root, "docs"), ".pb-*"));
        Assert.Equal(ErrorCodes.NotFound, (await Run(b, "directory_overwrite", new { connection = Conn, path = "docs/nothing.txt", content = "x" })).Code);

        Assert.True((await Ok(b, "directory_rename", new { connection = Conn, from = "docs/new.txt", to = "docs/renamed.txt" })).GetProperty("result").GetProperty("renamed").GetBoolean());
        Assert.False(File.Exists(Path.Combine(Root, "docs", "new.txt")));
        Assert.True(File.Exists(Path.Combine(Root, "docs", "renamed.txt")));
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Run(b, "directory_rename", new { connection = Conn, from = "docs/renamed.txt", to = "docs/b.txt" })).Code);
        Assert.Equal("beta", File.ReadAllText(Path.Combine(Root, "docs", "b.txt")));
        // A folder cannot be moved into itself.
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "directory_rename", new { connection = Conn, from = "docs", to = "docs/inner" })).Code);

        Assert.True((await Ok(b, "directory_delete", new { connection = Conn, path = "docs/renamed.txt" })).GetProperty("result").GetProperty("deleted").GetBoolean());
        Assert.False(File.Exists(Path.Combine(Root, "docs", "renamed.txt")));
        // A folder with something in it is not deleted, and nothing is ever deleted recursively.
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Run(b, "directory_delete", new { connection = Conn, path = "docs" })).Code);
        Assert.True(File.Exists(Path.Combine(Root, "docs", "b.txt")));
        Assert.Equal(ErrorCodes.NotFound, (await Run(b, "directory_delete", new { connection = Conn, path = "docs/nothing.txt" })).Code);
    }

    [Fact]
    public async Task Reads_are_bounded_and_binary_files_come_back_as_base64()
    {
        File.WriteAllBytes(Path.Combine(Root, "docs", "big.bin"), new byte[2000]);
        File.WriteAllBytes(Path.Combine(Root, "docs", "bytes.bin"), [0xff, 0xfe, 0x00, 0x80]);
        await using var b = await ArrangeAsync(maxReadBytes: 1000);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Run(b, "directory_read", new { connection = Conn, path = "docs/big.bin" })).Code);
        var r = (await Ok(b, "directory_read", new { connection = Conn, path = "docs/bytes.bin" })).GetProperty("result");
        Assert.Equal("base64", r.GetProperty("encoding").GetString());
        Assert.Equal(Convert.ToBase64String([0xff, 0xfe, 0x00, 0x80]), r.GetProperty("content").GetString());
        // Writes are bounded by the channel's string limit.
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "directory_create", new { connection = Conn, path = "docs/long.txt", content = new string('x', DirectoryConnector.MaxContentChars + 1) })).Code);
        Assert.False(File.Exists(Path.Combine(Root, "docs", "long.txt")));
    }

    [Fact]
    public async Task A_large_file_is_cut_to_fit_the_result_limit_and_says_so_instead_of_failing()
    {
        // 300 KB of text is within the connection's read limit, but a tool result may not exceed 64 KB.
        File.WriteAllText(Path.Combine(Root, "docs", "large.txt"), string.Join("\n", Enumerable.Range(0, 20_000).Select(i => "line " + i)));
        await using var b = await ArrangeAsync();
        var r = await Ok(b, "directory_read", new { connection = Conn, path = "docs/large.txt" });
        Assert.True(r.GetProperty("result").GetProperty("truncated").GetBoolean());
        Assert.StartsWith("line 0\nline 1\n", r.GetProperty("result").GetProperty("content").GetString());
        Assert.True(r.GetProperty("result").GetProperty("content").GetString()!.Length <= 20_000);
        Assert.True(r.GetProperty("result").GetProperty("size").GetInt32() > 200_000);
        // Binary content is cut by its encoded size as well.
        File.WriteAllBytes(Path.Combine(Root, "docs", "large.bin"), Enumerable.Range(0, 100_000).Select(i => (byte)(0x80 | (i % 128))).ToArray());
        var bin = await Ok(b, "directory_read", new { connection = Conn, path = "docs/large.bin" });
        Assert.Equal("base64", bin.GetProperty("result").GetProperty("encoding").GetString());
        Assert.True(bin.GetProperty("result").GetProperty("truncated").GetBoolean());
        Assert.True(bin.GetProperty("result").GetProperty("content").GetString()!.Length <= 20_000);
    }

    [Fact]
    public async Task Only_the_operations_granted_are_offered()
    {
        await using var b = await ArrangeAsync(operation: "read", allowAll: false);
        await using var c = await b.AgentAsync();
        var r = await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None);
        var names = r.Result!.Value.GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()!).ToArray();
        Assert.Contains("directory_read", names);
        Assert.DoesNotContain("directory_overwrite", names);
        Assert.DoesNotContain("directory_delete", names);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "directory_delete", new { connection = Conn, path = "docs/a.txt" })).Code);
        Assert.True(File.Exists(Path.Combine(Root, "docs", "a.txt")));
    }

    // ---------- configuration ----------

    [Fact]
    public async Task Bad_roots_and_patterns_are_rejected_with_field_names()
    {
        await using var b = new TestBroker();
        async Task<IpcResponse> Create(object config) => await b.AdminCallAsync("admin.connections.create", new { id = "bad", type = "directory", name = "Bad", config });
        foreach (var config in new object[]
        {
            new { root = "relative/folder" },
            new { root = Path.Combine(_work, "does-not-exist") },
            new { root = Path.GetPathRoot(_work)! },
            new { root = Root, allow = new[] { "../x" } },
            new { root = Root, allow = new[] { "/abs" } },
            new { root = Root, deny = new[] { "a\\b" } },
            new { root = Root, maxReadBytes = 0 },
            new { root = Root, maxReadBytes = DirectoryConnector.HardMaxReadBytes + 1 },
            new { root = Root, surprise = true },
        })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Create(config)).Error?.Code);
        Assert.True((await Create(new { root = Root + Path.DirectorySeparatorChar + ".", allow = new[] { "docs/**" } })).Ok);
    }

    [Fact]
    public void Patterns_mean_names_stars_question_marks_and_depth_and_nothing_else()
    {
        bool M(string p, string s) => DirectoryConnector.Glob(p).IsMatch(s);
        Assert.True(M("docs/**", "docs/a.txt"));
        Assert.True(M("docs/**", "docs/x/y/z.txt"));
        Assert.True(M("docs/**", "docs"));
        Assert.False(M("docs/**", "docsx/a.txt"));
        Assert.False(M("docs/**", "top.txt"));
        Assert.True(M("*.txt", "top.txt"));
        Assert.False(M("*.txt", "docs/a.txt")); // * stays inside one name
        Assert.True(M("**/*.txt", "docs/a.txt"));
        Assert.True(M("docs/?.txt", "docs/a.txt"));
        Assert.False(M("docs/?.txt", "docs/ab.txt"));
        Assert.True(M("**", "anything/at/all"));
        // Regular-expression characters in a pattern are plain characters.
        Assert.True(M("a.b", "a.b"));
        Assert.False(M("a.b", "axb"));
        Assert.True(M("(x)+[y]", "(x)+[y]"));
        Assert.False(M("(x)+[y]", "xxy"));
        // Not patterns at all.
        foreach (var bad in new[] { "", " ", "/x", "a\\b", "../x", "a/../b", "x\0y", new string('a', 301) })
            Assert.Throws<ArgumentException>(() => DirectoryConnector.Glob(bad));
    }

    [Fact]
    public void Remembering_a_path_allows_exactly_that_path()
    {
        var c = new DirectoryConnector();
        var config = c.NormalizeConfig(JsonSerializer.SerializeToElement(new { root = Root, allow = Array.Empty<string>(), deny = new[] { "private/**" } }));
        var remembered = c.Remember(config, "read", JsonSerializer.SerializeToElement(new { path = "top.txt" }));
        Assert.Equal(["top.txt"], remembered.GetProperty("allow").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(["private/**"], remembered.GetProperty("deny").EnumerateArray().Select(e => e.GetString()));
        // The root cannot be remembered, and a path that is not valid is never turned into a pattern.
        Assert.Throws<ToolException>(() => c.Remember(config, "list", JsonSerializer.SerializeToElement(new { path = "" })));
        Assert.Throws<ToolException>(() => c.Remember(config, "read", JsonSerializer.SerializeToElement(new { path = "../x" })));
        Assert.Throws<ToolException>(() => c.Remember(config, "read", JsonSerializer.SerializeToElement(new { path = "a*" })));
    }
}
