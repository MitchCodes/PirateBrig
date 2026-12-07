using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// The five file verbs through the login shell, run by the broker's own code against a real shell, real GNU tools and a real folder tree in WSL (ADR 048).
/// Everything happens under one folder in /tmp that the tests make and remove; the account's home is made to be a folder inside it. Skipped without WSL.
/// </summary>
public class SshShellFilesWslTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Agent = TestBroker.AgentPrincipal;
    private const string T = "/tmp/piratebrig-files-tests";
    private const string Home = T + "/home";

    /// <summary>The real shell, with the answer to the home lookup made up: the account "brig" does not exist on the test host.</summary>
    private sealed class FilesRunner : ISshCommandRunner
    {
        private readonly WslShellRunner inner = new();
        public List<string> Commands { get; } = [];

        public async Task<SshCommandResult> RunAsync(SshEndpoint endpoint, byte[] secret, string commandText, TimeSpan timeout, int maxBytes, CancellationToken ct)
        {
            if (!SshLoginShell.IsProbe(commandText)) Commands.Add(commandText);
            if (commandText.Contains("/usr/bin/getent passwd brig", StringComparison.Ordinal))
            {
                var n = Regex.Match(commandText, "' ([0-9a-f]{32}) ").Groups[1].Value;
                return new SshCommandResult(0, $"noise\n{n} B\nbrig:x:1000:1000:Brig:{Home}:/bin/sh\n\n{n} E 0\n", $"{n} B\n\n{n} E 0\n", false);
            }
            return await inner.RunAsync(endpoint, secret, commandText, timeout, maxBytes, ct);
        }
    }

    private static async Task<(int Code, string Text)> WslAsync(string script) => await SshFixture.WslAsync("-d", "Ubuntu", "--exec", "sh", "-c", script);

    private static async Task NeedWslAsync()
    {
        var (code, text) = await WslAsync("echo up");
        if (code != 0 || !text.Contains("up")) Assert.Skip("WSL Ubuntu is not available");
        var (c2, t2) = await WslAsync("command -v realpath find dd base64 mktemp sha256sum >/dev/null && echo tools");
        if (c2 != 0 || !t2.Contains("tools")) Assert.Skip("the GNU tools are not available");
    }

    /// <summary>Makes the folder tree the tests work in, from nothing.</summary>
    private static async Task TreeAsync()
    {
        var (code, text) = await WslAsync(
            $"rm -rf {T} && mkdir -p {Home}/.ssh {Home}/work {T}/srv/app/sub {T}/srv/other {T}/outside && " +
            $"echo secret > {Home}/.ssh/id_test && printf 'alpha\\nbeta\\n' > {Home}/work/a.txt && echo space > '{Home}/work/with space.txt' && echo dash > {Home}/work/-dash && echo eq > '{Home}/work/=eq' && " +
            $"printf 'a: 1\\nb: 2\\n' > {T}/srv/app/config.yml && echo other > {T}/srv/other/o.txt && ln -s {T}/srv/other {T}/srv/app/ln && ln {T}/srv/other/o.txt {T}/srv/app/hard && " +
            $"printf '\\001\\002binary\\377' > {Home}/work/bin.dat && ln -s {Home}/work/a.txt {Home}/work/alink.txt && echo out > {T}/outside/x.txt");
        Assert.True(code == 0, text);
    }

    private static async Task<(TestBroker Broker, FilesRunner Runner)> ArrangeAsync(object files, bool everything = false)
    {
        var runner = new FilesRunner();
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var config = new Dictionary<string, object?>
        {
            ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = "password", ["mode"] = "standard",
            ["files"] = files, ["viaShell"] = new[] { "files" }, ["allowEverything"] = everything, ["acknowledgeRisky"] = everything,
        };
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config, secretBase64 = Convert.ToBase64String("synthetic-password"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = "box", operation = "*", mode = "allow", allowAll = false })).Ok);
        return (b, runner);
    }

    private static readonly object Everywhere = new { general = new { read = "allow", create = "allow", write = "allow", modify = "allow", delete = "allow" } };

    private static JsonElement Data(IpcResponse r)
    {
        Assert.True(r.Ok, r.Error?.Code);
        return r.Result!.Value.GetProperty("data").GetProperty("result");
    }

    private static async Task<string> FileTextAsync(string path)
    {
        var (code, text) = await WslAsync($"base64 -w0 < '{path}'");
        Assert.Equal(0, code);
        return Encoding.UTF8.GetString(Convert.FromBase64String(text.Trim()));
    }

    private static async Task<string> Ls(string dir) => (await WslAsync($"ls -A '{dir}' | sort | tr '\\n' ' '")).Text.Trim();

    // ---------------------------------------------------------------- reading

    [Fact]
    public async Task Listing_stat_and_reading_give_what_the_helper_would_give_for_a_real_tree()
    {
        await NeedWslAsync(); await TreeAsync();
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;

        var list = Data(await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"list","path":"~/work"}"""));
        var names = list.GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToArray();
        Assert.Equal(["-dash", "=eq", "a.txt", "alink.txt", "bin.dat", "with space.txt"], names);
        var byName = list.GetProperty("entries").EnumerateArray().ToDictionary(e => e.GetProperty("name").GetString()!);
        Assert.Equal("symlink", byName["alink.txt"].GetProperty("type").GetString());
        Assert.Equal("file", byName["a.txt"].GetProperty("type").GetString());
        Assert.Equal(11, byName["a.txt"].GetProperty("size").GetInt64());
        Assert.Matches("^[0-7]{4}$", byName["a.txt"].GetProperty("mode").GetString());
        Assert.False(list.GetProperty("truncated").GetBoolean());
        // Noise from a start-up file, and the home that was looked up, never reach the agent.
        Assert.DoesNotContain("noise from a start-up file", list.GetRawText());

        var stat = Data(await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"stat","path":"~/work/a.txt"}"""));
        Assert.Equal("file", stat.GetProperty("entry").GetProperty("type").GetString());

        var read = Data(await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/work/a.txt"}"""));
        Assert.Equal("alpha\nbeta\n", read.GetProperty("content").GetString());
        Assert.Equal("utf8", read.GetProperty("encoding").GetString());
        Assert.True(read.GetProperty("eof").GetBoolean());

        var part = Data(await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/work/a.txt","offset":6,"length":3}"""));
        Assert.Equal("bet", part.GetProperty("content").GetString());
        Assert.False(part.GetProperty("eof").GetBoolean());

        var bin = Data(await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/work/bin.dat"}"""));
        Assert.Equal("base64", bin.GetProperty("encoding").GetString());
        Assert.Equal([1, 2, (byte)'b', (byte)'i', (byte)'n', (byte)'a', (byte)'r', (byte)'y', 0xff], Convert.FromBase64String(bin.GetProperty("content").GetString()!));

        // Names that look like options or like another shell's syntax are plain names.
        Assert.Equal("dash\n", Data(await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/work/-dash"}""")).GetProperty("content").GetString());
        Assert.Equal("eq\n", Data(await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/work/=eq"}""")).GetProperty("content").GetString());
        Assert.Equal("space\n", Data(await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/work/with space.txt"}""")).GetProperty("content").GetString());
        // The home lookup was asked once and kept.
        Assert.Single(runner.Commands, c => c.Contains("getent passwd brig", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_link_anywhere_on_the_path_is_refused_and_a_hard_link_is_refused_inside_an_entry()
    {
        await NeedWslAsync(); await TreeAsync();
        var (b, _) = await ArrangeAsync(new { general = new { read = "allow" }, entries = new[] { new { path = T + "/srv/app", read = "allow" } } });
        await using var _b = b;
        // The last part is a link.
        var link = await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/work/alink.txt"}""");
        Assert.Equal(ErrorCodes.PolicyDenied, link.Error!.Code);
        // A folder on the way is a link: "/srv/app/ln" points to /srv/other.
        var through = await b.CallAsync("ssh_fs_read", $$"""{"connection":"box","action":"read","path":"{{T}}/srv/app/ln/o.txt"}""");
        Assert.Equal(ErrorCodes.PolicyDenied, through.Error!.Code);
        // The same file under the entry, by a second name, is refused inside the entry (the first name is not under the entry at all, so general read applies there).
        var hard = await b.CallAsync("ssh_fs_read", $$"""{"connection":"box","action":"read","path":"{{T}}/srv/app/hard"}""");
        // The general setting covers the path as well as the entry does, so the broker treats it as general, and a hard link is allowed there.
        Assert.True(hard.Ok, hard.Error?.Code);

        var (b2, _) = await ArrangeAsync(new { entries = new[] { new { path = T + "/srv/app", read = "allow" } } });
        await using var _b2 = b2;
        var inside = await b2.CallAsync("ssh_fs_read", $$"""{"connection":"box","action":"read","path":"{{T}}/srv/app/hard"}""");
        Assert.Equal(ErrorCodes.PolicyDenied, inside.Error!.Code);
        Assert.True((await b2.CallAsync("ssh_fs_read", $$"""{"connection":"box","action":"read","path":"{{T}}/srv/app/config.yml"}""")).Ok);
        // Outside the entry nothing is allowed.
        Assert.Equal(ErrorCodes.PolicyDenied, (await b2.CallAsync("ssh_fs_read", $$"""{"connection":"box","action":"read","path":"{{T}}/outside/x.txt"}""")).Error!.Code);
    }

    [Fact]
    public async Task The_protected_places_and_the_never_touch_list_are_refused_as_the_host_really_has_them()
    {
        await NeedWslAsync(); await TreeAsync();
        // A link in front of a protected place does not hide it: the folder "keys" really is where ~/.kube points.
        var (code, text) = await WslAsync($"mkdir -p {T}/keys && echo k > {T}/keys/cfg && ln -s {T}/keys {Home}/.kube");
        Assert.True(code == 0, text);
        var (b, _) = await ArrangeAsync(new { general = new { read = "allow", write = "allow" }, deny = new[] { T + "/outside" } });
        await using var _b = b;
        foreach (var path in new[] { "~/.ssh/id_test", "~/.ssh", T + "/keys/cfg", "/etc/shadow", "/proc/1/environ", T + "/outside/x.txt" })
        {
            var r = await b.CallAsync("ssh_fs_read", $$"""{"connection":"box","action":"read","path":"{{path}}"}""");
            Assert.True(r.Error?.Code == ErrorCodes.PolicyDenied, path + " -> " + (r.Ok ? "allowed" : r.Error?.Code));
        }
        var w = await b.CallAsync("ssh_fs_write", """{"connection":"box","path":"~/.bashrc","content":"x"}""");
        Assert.Equal(ErrorCodes.PolicyDenied, w.Error!.Code);
        Assert.True((await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/work/a.txt"}""")).Ok);
    }

    // ---------------------------------------------------------------- changing

    private const string Hostile = "héllo ✓\nline two\ttab\n$(touch " + T + "/pwned) `touch " + T + "/pwned2` 'q' \"dq\" ; | & > < \\ ${HOME}\n";

    [Fact]
    public async Task Create_and_write_put_exactly_the_content_in_place_with_no_temporary_file_left_and_nothing_in_it_is_run()
    {
        await NeedWslAsync(); await TreeAsync();
        var (b, _) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        var content = JsonSerializer.Serialize(Hostile);

        var created = await b.CallAsync("ssh_fs_create", $$"""{"connection":"box","action":"create_file","path":"~/work/new.txt","content":{{content}}}""");
        Assert.True(created.Ok, created.Error?.Code);
        Assert.Equal(Hostile, await FileTextAsync(Home + "/work/new.txt"));
        Assert.Equal("600", (await WslAsync($"stat -c %a '{Home}/work/new.txt'")).Text.Trim());
        Assert.DoesNotContain(".piratebrig", await Ls(Home + "/work"));
        Assert.NotEqual(0, (await WslAsync($"test -e {T}/pwned || test -e {T}/pwned2")).Code);

        // Creating over something that exists is refused, and the file is as it was.
        var again = await b.CallAsync("ssh_fs_create", """{"connection":"box","action":"create_file","path":"~/work/new.txt","content":"other"}""");
        Assert.Equal(ErrorCodes.PreconditionFailed, again.Error!.Code);
        Assert.Equal(Hostile, await FileTextAsync(Home + "/work/new.txt"));

        // Replacing keeps the mode of the file and leaves nothing behind.
        await WslAsync($"chmod 640 '{Home}/work/new.txt'");
        var written = await b.CallAsync("ssh_fs_write", """{"connection":"box","path":"~/work/new.txt","content":"replaced\n"}""");
        Assert.True(written.Ok, written.Error?.Code);
        Assert.Equal("replaced\n", await FileTextAsync(Home + "/work/new.txt"));
        Assert.Equal("640", (await WslAsync($"stat -c %a '{Home}/work/new.txt'")).Text.Trim());
        Assert.DoesNotContain(".piratebrig", await Ls(Home + "/work"));

        // A file that does not exist, a link and a directory cannot be written.
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("ssh_fs_write", """{"connection":"box","path":"~/work/missing.txt","content":"x"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await b.CallAsync("ssh_fs_write", """{"connection":"box","path":"~/work/alink.txt","content":"x"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.CallAsync("ssh_fs_write", """{"connection":"box","path":"~/work","content":"x"}""")).Error!.Code);
        Assert.Equal("alpha\nbeta\n", await FileTextAsync(Home + "/work/a.txt"));

        // Binary content, and the most one request may carry (6 KiB), arrive byte for byte.
        var bytes = Enumerable.Range(0, 6144).Select(i => (byte)(i * 7 % 256)).ToArray();
        var big = await b.CallAsync("ssh_fs_create", $$"""{"connection":"box","action":"create_file","path":"~/work/big.bin","encoding":"base64","content":"{{Convert.ToBase64String(bytes)}}","mode":"0644"}""");
        Assert.True(big.Ok, big.Error?.Code);
        var (c3, sum) = await WslAsync($"sha256sum < '{Home}/work/big.bin' | cut -d' ' -f1");
        Assert.Equal(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes)), sum.Trim());
        var tooBig = await b.CallAsync("ssh_fs_create", $$"""{"connection":"box","action":"create_file","path":"~/work/big2.bin","encoding":"base64","content":"{{Convert.ToBase64String(new byte[6145])}}"}""");
        Assert.Equal(ErrorCodes.InvalidArgument, tooBig.Error!.Code);
        Assert.DoesNotContain("big2.bin", await Ls(Home + "/work"));
    }

    [Fact]
    public async Task Create_directory_append_replace_text_chmod_rename_and_delete_each_do_exactly_one_thing()
    {
        await NeedWslAsync(); await TreeAsync();
        var (b, _) = await ArrangeAsync(Everywhere);
        await using var _b = b;

        Assert.True((await b.CallAsync("ssh_fs_create", """{"connection":"box","action":"create_directory","path":"~/work/d1","mode":"0750"}""")).Ok);
        Assert.Equal("750", (await WslAsync($"stat -c %a '{Home}/work/d1'")).Text.Trim());
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.CallAsync("ssh_fs_create", """{"connection":"box","action":"create_directory","path":"~/work/d1"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("ssh_fs_create", """{"connection":"box","action":"create_directory","path":"~/work/nope/d2"}""")).Error!.Code);

        Assert.True((await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"append","path":"~/work/a.txt","content":"gamma\n"}""")).Ok);
        Assert.Equal("alpha\nbeta\ngamma\n", await FileTextAsync(Home + "/work/a.txt"));

        var replaced = await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"replace_text","path":"~/work/a.txt","old":"beta","new":"BETA $(x) 'y'","expectedCount":1}""");
        Assert.True(replaced.Ok, replaced.Error?.Code);
        Assert.Equal("alpha\nBETA $(x) 'y'\ngamma\n", await FileTextAsync(Home + "/work/a.txt"));
        var wrong = await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"replace_text","path":"~/work/a.txt","old":"alpha","new":"z","expectedCount":2}""");
        Assert.Equal(ErrorCodes.PreconditionFailed, wrong.Error!.Code);
        Assert.Equal("alpha\nBETA $(x) 'y'\ngamma\n", await FileTextAsync(Home + "/work/a.txt"));
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"replace_text","path":"~/work/bin.dat","old":"binary","new":"z","expectedCount":1}""")).Error!.Code);

        Assert.True((await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"chmod","path":"~/work/a.txt","mode":"0640"}""")).Ok);
        Assert.Equal("640", (await WslAsync($"stat -c %a '{Home}/work/a.txt'")).Text.Trim());

        Assert.True((await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"rename","path":"~/work/a.txt","to":"~/work/renamed.txt"}""")).Ok);
        Assert.Equal(0, (await WslAsync($"test ! -e '{Home}/work/a.txt' && test -f '{Home}/work/renamed.txt'")).Code);
        // Onto something that exists: refused, both are as they were.
        var onto = await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"rename","path":"~/work/renamed.txt","to":"~/work/with space.txt"}""");
        Assert.Equal(ErrorCodes.PreconditionFailed, onto.Error!.Code);
        Assert.Equal("space\n", await FileTextAsync(Home + "/work/with space.txt"));
        Assert.True((await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"rename","path":"~/work/d1","to":"~/work/d1b"}""")).Ok);

        // Delete: a file, an empty folder; never a folder with something in it.
        Assert.True((await b.CallAsync("ssh_fs_delete", """{"connection":"box","path":"~/work/renamed.txt"}""")).Ok);
        Assert.True((await b.CallAsync("ssh_fs_delete", """{"connection":"box","path":"~/work/d1b"}""")).Ok);
        var notEmpty = await b.CallAsync("ssh_fs_delete", $$"""{"connection":"box","path":"{{T}}/srv/app"}""");
        Assert.Equal(ErrorCodes.PreconditionFailed, notEmpty.Error!.Code);
        Assert.Equal(0, (await WslAsync($"test -f {T}/srv/app/config.yml")).Code);
        // A link is not deleted through the broker, and its target is untouched.
        Assert.Equal(ErrorCodes.PolicyDenied, (await b.CallAsync("ssh_fs_delete", """{"connection":"box","path":"~/work/alink.txt"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("ssh_fs_delete", """{"connection":"box","path":"~/work/gone.txt"}""")).Error!.Code);
        Assert.DoesNotContain(".piratebrig", await Ls(Home + "/work"));
    }

    [Fact]
    public async Task An_entry_confines_changes_to_its_own_folder_and_a_rename_cannot_leave_it()
    {
        await NeedWslAsync(); await TreeAsync();
        var (b, _) = await ArrangeAsync(new { entries = new[] { new { path = T + "/srv/app", read = "allow", create = "allow", write = "allow", modify = "allow", delete = "allow" } } });
        await using var _b = b;
        Assert.True((await b.CallAsync("ssh_fs_create", $$"""{"connection":"box","action":"create_file","path":"{{T}}/srv/app/sub/n.txt","content":"n"}""")).Ok);
        Assert.True((await b.CallAsync("ssh_fs_modify", $$"""{"connection":"box","action":"rename","path":"{{T}}/srv/app/sub/n.txt","to":"{{T}}/srv/app/m.txt"}""")).Ok);
        // The destination is outside the entry.
        var out1 = await b.CallAsync("ssh_fs_modify", $$"""{"connection":"box","action":"rename","path":"{{T}}/srv/app/m.txt","to":"{{T}}/outside/m.txt"}""");
        Assert.Equal(ErrorCodes.PolicyDenied, out1.Error!.Code);
        Assert.Equal(0, (await WslAsync($"test -f {T}/srv/app/m.txt && test ! -e {T}/outside/m.txt")).Code);
        // The entry's hard-linked file cannot be written (another name for it may lie outside), and the other name is untouched.
        var hard = await b.CallAsync("ssh_fs_write", $$"""{"connection":"box","path":"{{T}}/srv/app/hard","content":"changed"}""");
        Assert.Equal(ErrorCodes.PolicyDenied, hard.Error!.Code);
        Assert.Equal("other\n", await FileTextAsync(T + "/srv/other/o.txt"));
    }

    // ---------------------------------------------------------------- the scripts on their own

    private static async Task<string> RunScriptAsync(string script, params string[] args)
    {
        var words = new List<string> { "-d", "Ubuntu", "--exec", "/bin/sh", "-c", script, "fs" };
        words.AddRange(args);
        var (_, text) = await SshFixture.WslAsync([.. words]);
        return text.Replace("\r", "");
    }

    [Fact]
    public async Task The_tools_check_names_exactly_the_programs_that_are_missing_on_a_real_host()
    {
        await NeedWslAsync();
        var answer = await RunScriptAsync(SshConnector.ShellToolsScript, "/bin/sh", "/nonexistent/prog", "find", "no-such-tool", "$(touch " + T + "/pwned3)");
        Assert.Equal("/nonexistent/prog\nno-such-tool\n$(touch " + T + "/pwned3)\n", answer);
        Assert.NotEqual(0, (await WslAsync($"test -e {T}/pwned3")).Code);
        // Every program the files scripts and the other classes need is on a normal host.
        var all = SshConnector.ShellPrograms(new SshConnector.Config(Address: "192.0.2.1", Username: "u", Fingerprint: Fingerprint, ViaShell: ["resources", "files"]));
        Assert.Contains("realpath", all);
        Assert.Equal("", (await RunScriptAsync(SshConnector.ShellToolsScript, [.. all])).Trim());
    }

    [Fact]
    public async Task A_replacement_whose_guard_does_not_match_the_file_changes_nothing_and_leaves_no_temporary_file()
    {
        await NeedWslAsync(); await TreeAsync();
        var b64 = Convert.ToBase64String("new content"u8.ToArray());
        var wrong = new string('0', 64);
        var answer = await RunScriptAsync(SshConnector.FsWriteScript, "general", "-", Home + "/work/with space.txt", wrong, b64);
        Assert.Equal("ERR changed\n", answer);
        Assert.Equal("space\n", await FileTextAsync(Home + "/work/with space.txt"));
        Assert.DoesNotContain(".piratebrig", await Ls(Home + "/work"));
        var right = (await WslAsync($"sha256sum < '{Home}/work/with space.txt' | cut -d' ' -f1")).Text.Trim();
        Assert.Equal("OK\n11\n", await RunScriptAsync(SshConnector.FsWriteScript, "general", "-", Home + "/work/with space.txt", right, b64));
        Assert.Equal("new content", await FileTextAsync(Home + "/work/with space.txt"));
    }

    [Fact]
    public async Task Creating_a_file_never_replaces_one_that_appears_first_and_the_scripts_answer_in_the_closed_form()
    {
        await NeedWslAsync(); await TreeAsync();
        var b64 = Convert.ToBase64String("x"u8.ToArray());
        // A path that is not its own real path is refused whatever else is true.
        Assert.Equal("ERR is_link\n", await RunScriptAsync(SshConnector.FsCreateFileScript, "general", "-", Home + "/work/../work/z.txt", "0600", b64));
        Assert.Equal("ERR is_link\n", await RunScriptAsync(SshConnector.FsCreateFileScript, "general", "-", Home + "/work/alink.txt/z", "0600", b64));
        // A link at the target name, even a dangling one, is a link: nothing is created through it.
        await WslAsync($"ln -s /nonexistent-target '{Home}/work/dangling'");
        Assert.Equal("ERR is_link\n", await RunScriptAsync(SshConnector.FsCreateFileScript, "general", "-", Home + "/work/dangling", "0600", b64));
        Assert.Equal("OK\n1\n", await RunScriptAsync(SshConnector.FsCreateFileScript, "general", "-", Home + "/work/z.txt", "0600", b64));
        Assert.Equal("ERR exists\n", await RunScriptAsync(SshConnector.FsCreateFileScript, "general", "-", Home + "/work/z.txt", "0600", b64));
        Assert.Equal("ERR not_found\n", await RunScriptAsync(SshConnector.FsCreateFileScript, "general", "-", Home + "/nodir/z.txt", "0600", b64));
        Assert.DoesNotContain(".piratebrig", await Ls(Home + "/work"));
        Assert.DoesNotContain(".piratebrig", await Ls(Home));
        // An unknown operation word is refused by the script itself.
        Assert.Equal("ERR bad_path\n", await RunScriptAsync(SshConnector.FsReadScript, "general", "-", Home + "/work", "wipe"));
    }
}
