using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>The file operations of the SSH connection: which setting covers a path, what is refused whatever the settings say, what is sent to the helper and what comes back (ADR 044).</summary>
public class SshFilesTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Agent = TestBroker.AgentPrincipal;

    private static string RepoRoot() => Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));

    private static Dictionary<string, object?> Config(object? files, string[]? deny = null, bool allowEverything = false) => new()
    {
        ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = "key", ["mode"] = "strict",
        ["files"] = files, ["deny"] = deny ?? [], ["allowEverything"] = allowEverything, ["acknowledgeRisky"] = allowEverything,
    };

    private static readonly object Everywhere = new { general = new { read = "allow", create = "allow", write = "allow", modify = "allow", delete = "allow" } };

    private static async Task<(TestBroker Broker, RecordingRunner Runner)> ArrangeAsync(object config, bool allowAll = false, string operation = "*")
    {
        var runner = new RecordingRunner();
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config, secretBase64 = Convert.ToBase64String("synthetic-private-key-material"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = "box", operation, mode = "allow", allowAll })).Ok);
        return (b, runner);
    }

    private static async Task<(string Verdict, string? Reason)> Verdict(TestBroker b, string operation, object arguments)
    {
        var r = await b.AdminCallAsync("admin.connections.check", new { id = "box", operation, arguments });
        Assert.True(r.Ok, r.Error?.Code + " " + JsonSerializer.Serialize(arguments));
        var v = r.Result!.Value;
        return (v.GetProperty("verdict").GetString()!, v.TryGetProperty("reason", out var reason) ? reason.GetString() : null);
    }

    private static string Ok(object result) => JsonSerializer.Serialize(new { v = 2, helper = HelperAssets.Version, ok = true, result });
    private static string Refused(string code) => JsonSerializer.Serialize(new { v = 2, helper = HelperAssets.Version, error = code });

    private static JsonElement Request(string command)
    {
        var parts = command.Split(' ').Select(x => x.Trim('\'')).ToArray();
        return JsonDocument.Parse(Convert.FromBase64String(parts[1])).RootElement.Clone();
    }

    private static string B64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));

    // ---------------------------------------------------------------- the spelling of a path, and the lists shared with the helper

    [Fact]
    public void A_path_is_judged_the_same_way_by_the_broker_and_the_helper_on_every_shared_example()
    {
        var vectors = JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "tests", "fixtures", "fs_paths.json"))).RootElement.GetProperty("vectors");
        Assert.True(vectors.GetArrayLength() > 40);
        foreach (var v in vectors.EnumerateArray())
        {
            var path = v.GetProperty("path").GetString();
            Assert.True(v.GetProperty("valid").GetBoolean() == (FsPath.Problem(path, v.GetProperty("allowRoot").GetBoolean()) is null), $"{path} (allowRoot {v.GetProperty("allowRoot").GetBoolean()})");
        }
        // The same limits as the helper's, checked in both places.
        Assert.NotNull(FsPath.Problem("/a\ud800b", false));
        Assert.Null(FsPath.Problem("/" + new string('a', 255), false));
        Assert.NotNull(FsPath.Problem("/" + new string('a', 256), false));
        Assert.Null(FsPath.Problem("/" + string.Join('/', Enumerable.Repeat("a", 40)), false));
        Assert.NotNull(FsPath.Problem("/" + string.Join('/', Enumerable.Repeat("a", 41)), false));
        var longest = "/" + string.Join('/', Enumerable.Repeat(new string('a', 255), 4));
        Assert.Equal(1024, longest.Length);
        Assert.Null(FsPath.Problem(longest, false));
        Assert.NotNull(FsPath.Problem(longest + "/b", false));
    }

    private static string[] Floor(string name)
    {
        var m = Regex.Match(HelperAssets.Text, name + @" = \((.*?)\n\)", RegexOptions.Singleline);
        Assert.True(m.Success, name);
        return Regex.Matches(m.Groups[1].Value, "\"([^\"]+)\"").Select(x => x.Groups[1].Value).ToArray();
    }

    [Fact]
    public void The_protected_paths_are_the_ones_the_helper_protects()
    {
        Assert.Equal(Floor("WRITE_FLOOR").Order(StringComparer.Ordinal), FsPolicy.WriteFloor.Order(StringComparer.Ordinal));
        Assert.Equal(Floor("READ_FLOOR").Order(StringComparer.Ordinal), FsPolicy.ReadFloor.Order(StringComparer.Ordinal));
        foreach (var root in FsPolicy.ReadFloor)
        {
            Assert.NotNull(FsPolicy.Floor(root, "read", "/usr/local/sbin/piratebrig-exec"));
            Assert.NotNull(FsPolicy.Floor(root + "/child", "read", "/usr/local/sbin/piratebrig-exec"));
            Assert.NotNull(FsPolicy.Floor(root + "/child", "delete", "/usr/local/sbin/piratebrig-exec"));
            Assert.Null(FsPolicy.Floor(root + "x", "read", "/usr/local/sbin/piratebrig-exec"));
        }
        foreach (var root in FsPolicy.WriteFloor)
        {
            foreach (var verb in new[] { "create", "write", "modify", "delete" })
                Assert.NotNull(FsPolicy.Floor(root + "/child", verb, "/usr/local/sbin/piratebrig-exec"));
        }
        // A change is judged against both lists; a read only against the read list.
        Assert.Null(FsPolicy.Floor("~/.bashrc", "read", "/usr/local/sbin/piratebrig-exec"));
        Assert.NotNull(FsPolicy.Floor("~/.bashrc", "write", "/usr/local/sbin/piratebrig-exec"));
        Assert.NotNull(FsPolicy.Floor("~/.ssh/id_ed25519", "read", "/usr/local/sbin/piratebrig-exec"));
        Assert.NotNull(FsPolicy.Floor("/etc/ssh/ssh_host_rsa_key", "read", "/usr/local/sbin/piratebrig-exec"));
        Assert.Null(FsPolicy.Floor("/etc/ssh/ssh_host_rsa_key.pub", "read", "/usr/local/sbin/piratebrig-exec"));
        Assert.Null(FsPolicy.Floor("/etc/ssh/sshd_config", "read", "/usr/local/sbin/piratebrig-exec"));
        Assert.NotNull(FsPolicy.Floor("/opt/helper/piratebrig-exec", "write", "/opt/helper/piratebrig-exec"));
        Assert.Null(FsPolicy.Floor("/srv/app/config.yml", "write", "/usr/local/sbin/piratebrig-exec"));
    }

    // ---------------------------------------------------------------- which setting covers a path

    [Fact]
    public void The_more_permissive_of_the_general_setting_and_the_most_specific_entry_covers_a_path()
    {
        var files = new FilesAccess(
            new FsVerbs(Read: AccessMode.Review, Write: AccessMode.Review),
            [new FsEntry("~/data", Read: AccessMode.Allow, Write: AccessMode.Allow), new FsEntry("~/data/shared", Read: AccessMode.Review, Write: AccessMode.Review), new FsEntry("/srv/app/config.yml", Modify: AccessMode.Allow)]);

        // Inside an entry that is more permissive, the request is confined to that entry's root.
        var inside = FsPolicy.Resolve(files, "read", "~/data/notes.txt", false);
        Assert.Equal((AccessMode.Allow, "entry", "~/data"), (inside.Mode, inside.Source, inside.Root));
        // Of two entries that cover a path the more permissive wins, so a deeper entry set to review does not tighten what a wider entry allows.
        var shared = FsPolicy.Resolve(files, "read", "~/data/shared/x", false);
        Assert.Equal((AccessMode.Allow, "entry", "~/data"), (shared.Mode, shared.Source, shared.Root));
        // Outside every entry only the general setting counts.
        var outside = FsPolicy.Resolve(files, "read", "/srv/other", false);
        Assert.Equal((AccessMode.Review, "general", (string?)null), (outside.Mode, outside.Source, outside.Root));
        // An entry for one file covers that file only.
        Assert.Equal("entry", FsPolicy.Resolve(files, "modify", "/srv/app/config.yml", false).Source);
        Assert.Null(FsPolicy.Resolve(files, "modify", "/srv/app/config.yml.bak", false).Mode);
        // A verb nobody set is off.
        Assert.Null(FsPolicy.Resolve(files, "delete", "~/data/x", false).Mode);
        // An entry that only matches as a prefix of a name does not cover it.
        Assert.Equal("general", FsPolicy.Resolve(files, "read", "~/database/x", false).Source);
        // General allow beats an entry's review: the wider scope is the one that applies.
        var wide = FsPolicy.Resolve(new FilesAccess(new FsVerbs(Read: AccessMode.Allow), [new FsEntry("~/data", Read: AccessMode.Review)]), "read", "~/data/x", false);
        Assert.Equal((AccessMode.Allow, "general"), (wide.Mode, wide.Source));
        // Allow everything is general and allowing, whatever is set.
        Assert.Equal((AccessMode.Allow, "general"), (FsPolicy.Resolve(null, "delete", "/anything", true).Mode, FsPolicy.Resolve(null, "delete", "/anything", true).Source));
        // Tools are offered while any path has a setting.
        Assert.Equal(AccessMode.Allow, FsPolicy.Best(files, "read"));
        Assert.Equal(AccessMode.Allow, FsPolicy.Best(files, "modify"));
        Assert.Null(FsPolicy.Best(files, "delete"));
        Assert.Null(FsPolicy.Best(null, "read"));
    }

    // ---------------------------------------------------------------- verdicts

    [Fact]
    public async Task Each_kind_of_request_follows_the_setting_of_the_path_it_names()
    {
        var (b, runner) = await ArrangeAsync(Config(new
        {
            general = new { read = "allow", create = "review" },
            entries = new[] { new { path = "~/site", read = "allow", create = "allow", write = "review", modify = "review", delete = "off" } },
        }));
        await using var _b = b;
        Assert.Equal("listed", (await Verdict(b, "fs_read", new { action = "read", path = "/etc/hostname" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "fs_read", new { action = "list", path = "~/site" })).Verdict);
        Assert.Equal("review", (await Verdict(b, "fs_create", new { action = "create_file", path = "/srv/new.txt", content = "x" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "fs_create", new { action = "create_file", path = "~/site/new.txt", content = "x" })).Verdict);
        Assert.Equal("review", (await Verdict(b, "fs_write", new { path = "~/site/index.html", content = "x" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "fs_write", new { path = "/srv/index.html", content = "x" })).Verdict);
        Assert.Equal("review", (await Verdict(b, "fs_modify", new { action = "chmod", path = "~/site/index.html", mode = "0644" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "fs_delete", new { path = "~/site/old.html" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "fs_delete", new { path = "/srv/old.html" })).Verdict);
        Assert.Empty(runner.Commands);
    }

    [Fact]
    public async Task What_is_protected_or_never_to_be_touched_is_refused_even_with_allow_everything()
    {
        var (b, runner) = await ArrangeAsync(Config(new { general = new { read = "allow", write = "allow" }, deny = new[] { "~/private", "/srv/ledger.db" } }, allowEverything: true), allowAll: true);
        await using var _b = b;
        // Allow everything lifts every setting...
        Assert.Equal("listed", (await Verdict(b, "fs_delete", new { path = "/srv/anything.txt" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "fs_modify", new { action = "rename", path = "/srv/a.txt", to = "/opt/b.txt" })).Verdict);
        // ...but not the floors...
        foreach (var path in new[] { "~/.ssh/authorized_keys", "/etc/passwd", "/etc/sudoers.d/x", "~/.bashrc", "/usr/local/sbin/piratebrig-exec" })
        {
            var v = await Verdict(b, "fs_write", new { path, content = "x" });
            Assert.Equal("blocked", v.Verdict);
            Assert.Contains("never", v.Reason);
        }
        Assert.Equal("blocked", (await Verdict(b, "fs_read", new { action = "read", path = "~/.ssh/id_ed25519" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "fs_read", new { action = "list", path = "/proc" })).Verdict);
        // ...nor the owner's own never-touch list, for any action, including as the end of a rename.
        Assert.Equal("blocked", (await Verdict(b, "fs_read", new { action = "read", path = "~/private/notes.txt" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "fs_delete", new { path = "/srv/ledger.db" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "fs_modify", new { action = "rename", path = "/srv/a.txt", to = "~/private/a.txt" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "fs_modify", new { action = "rename", path = "~/.bashrc", to = "/srv/rc" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "fs_read", new { action = "read", path = "/srv/ledger.db.bak" })).Verdict);
        Assert.Empty(runner.Commands);
    }

    [Fact]
    public async Task A_rename_has_to_stay_inside_one_permitted_area()
    {
        var (b, _) = await ArrangeAsync(Config(new { entries = new[] { new { path = "~/a", modify = "allow" }, new { path = "~/b", modify = "allow" } } }));
        await using var _b = b;
        Assert.Equal("listed", (await Verdict(b, "fs_modify", new { action = "rename", path = "~/a/x", to = "~/a/sub/y" })).Verdict);
        var across = await Verdict(b, "fs_modify", new { action = "rename", path = "~/a/x", to = "~/b/x" });
        Assert.Equal("blocked", across.Verdict);
        Assert.Contains("same file setting", across.Reason);
        Assert.Equal("blocked", (await Verdict(b, "fs_modify", new { action = "rename", path = "~/a/x", to = "/tmp/x" })).Verdict);
        // Where the general setting is the more permissive, both ends are general and the rename is as allowed as that.
        var (r, _) = await ArrangeAsync(Config(new { general = new { modify = "allow" }, entries = new[] { new { path = "~/r", modify = "review" } } }));
        await using var _r = r;
        Assert.Equal("listed", (await Verdict(r, "fs_modify", new { action = "rename", path = "~/r/x", to = "~/r/y" })).Verdict);
    }

    [Fact]
    public async Task Allow_everything_is_the_only_thing_that_turns_the_file_tools_on_without_a_setting()
    {
        var (b, _) = await ArrangeAsync(Config(null, allowEverything: true));
        await using var _b = b;
        await using var c = await b.AgentAsync();
        var names = (await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()).ToArray();
        foreach (var tool in new[] { "ssh_fs_read", "ssh_fs_create", "ssh_fs_write", "ssh_fs_modify", "ssh_fs_delete", "ssh_files" })
            Assert.Contains(tool, names);
    }

    // ---------------------------------------------------------------- arguments

    [Fact]
    public async Task Arguments_that_are_not_exactly_one_of_the_documented_shapes_are_refused_before_anything_is_judged()
    {
        var (b, runner) = await ArrangeAsync(Config(Everywhere), allowAll: true);
        await using var _b = b;
        var big = new string('x', FsPolicy.MaxContentBytes + 1);
        (string Operation, object Args)[] bad =
        [
            ("fs_read", new { action = "read", path = "relative/path" }), ("fs_read", new { action = "read", path = "/etc/../shadow" }), ("fs_read", new { action = "read", path = "/etc//hosts" }),
            ("fs_read", new { action = "read", path = "~root/x" }), ("fs_read", new { action = "read", path = "/etc/host*" }), ("fs_read", new { action = "read", path = "/a\u0001b" }),
            ("fs_read", new { action = "read" }), ("fs_read", new { path = "/etc/hosts" }), ("fs_read", new { action = "cat", path = "/etc/hosts" }), ("fs_read", new { action = "list", path = "/etc", offset = 1 }),
            ("fs_read", new { action = "stat", path = "/etc", length = 1 }), ("fs_read", new { action = "read", path = "/etc/hosts", content = "x" }), ("fs_read", new { action = "read", path = "/etc/hosts", length = 0 }),
            ("fs_read", new { action = "read", path = "/etc/hosts", length = FsPolicy.MaxContentBytes + 1 }), ("fs_read", new { action = "read", path = "/etc/hosts", offset = -1 }),
            ("fs_create", new { action = "create_file", path = "/" }), ("fs_create", new { action = "create_file", path = "/srv/x", content = big }),
            ("fs_create", new { action = "create_file", path = "/srv/x", content = "***", encoding = "base64" }), ("fs_create", new { action = "create_file", path = "/srv/x", content = "x", encoding = "latin1" }),
            ("fs_create", new { action = "create_directory", path = "/srv/x", content = "x" }), ("fs_create", new { action = "create_file", path = "/srv/x", mode = "0666" }), ("fs_create", new { action = "create_file", path = "/srv/x", mode = "4755" }),
            ("fs_create", new { action = "create_file", path = "/srv/x", to = "/srv/y" }), ("fs_create", new { action = "make", path = "/srv/x" }),
            ("fs_write", new { path = "/srv/x" }), ("fs_write", new { path = "/srv/x", content = big }), ("fs_write", new { path = "/srv/x", content = "x", action = "write" }), ("fs_write", new { path = "/", content = "x" }),
            ("fs_modify", new { action = "append", path = "/srv/x" }), ("fs_modify", new { action = "append", path = "/srv/x", content = "" }), ("fs_modify", new { action = "append", path = "/srv/x", content = "a", old = "b" }),
            ("fs_modify", new { action = "replace_text", path = "/srv/x", @new = "b", expectedCount = 1 }), ("fs_modify", new { action = "replace_text", path = "/srv/x", old = "", @new = "b", expectedCount = 1 }),
            ("fs_modify", new { action = "replace_text", path = "/srv/x", old = "a", expectedCount = 1 }), ("fs_modify", new { action = "replace_text", path = "/srv/x", old = "a", @new = "b" }),
            ("fs_modify", new { action = "replace_text", path = "/srv/x", old = "a", @new = "b", expectedCount = 0 }), ("fs_modify", new { action = "replace_text", path = "/srv/x", old = "a", @new = "b", expectedCount = 101 }),
            ("fs_modify", new { action = "replace_text", path = "/srv/x", old = new string('a', FsPolicy.MaxReplaceOld + 1), @new = "b", expectedCount = 1 }),
            ("fs_modify", new { action = "replace_text", path = "/srv/x", old = "a", @new = new string('b', FsPolicy.MaxReplaceNew + 1), expectedCount = 1 }),
            ("fs_modify", new { action = "rename", path = "/srv/x" }), ("fs_modify", new { action = "rename", path = "/srv/x", to = "/srv/x" }), ("fs_modify", new { action = "rename", path = "/srv/x", to = "../y" }),
            ("fs_modify", new { action = "rename", path = "/srv/x", to = "/" }), ("fs_modify", new { action = "chmod", path = "/srv/x" }), ("fs_modify", new { action = "chmod", path = "/srv/x", mode = "4755" }),
            ("fs_modify", new { action = "chmod", path = "/srv/x", mode = "0666" }), ("fs_modify", new { action = "chmod", path = "/srv/x", mode = "0777" }), ("fs_modify", new { action = "chmod", path = "/srv/x", mode = "u+x" }),
            ("fs_modify", new { action = "chmod", path = "/srv/x", mode = "0o644" }), ("fs_modify", new { action = "chmod", path = "/srv/x", mode = "0644", to = "/srv/y" }), ("fs_modify", new { action = "truncate", path = "/srv/x" }),
            ("fs_delete", new { path = "/" }), ("fs_delete", new { path = "/srv/x/" }), ("fs_delete", new { path = "/srv/x", recursive = true }), ("fs_delete", new { path = "/srv/x", content = "" }),
        ];
        foreach (var (operation, args) in bad)
        {
            var r = await b.AdminCallAsync("admin.connections.check", new { id = "box", operation, arguments = args });
            Assert.False(r.Ok, operation + " " + JsonSerializer.Serialize(args));
        }
        Assert.Empty(runner.Commands);
    }

    // ---------------------------------------------------------------- what is sent to the helper

    [Fact]
    public async Task The_helper_is_told_the_scope_and_the_never_touch_list_and_always_gets_content_as_base64()
    {
        var (b, runner) = await ArrangeAsync(Config(new
        {
            general = new { read = "allow" },
            entries = new[] { new { path = "~/site", create = "allow", write = "allow", modify = "allow", delete = "allow" } },
            deny = new[] { "~/site/.git" },
        }), allowAll: true);
        await using var _b = b;
        runner.Reply = command => new SshCommandResult(0, Ok(Request(command).GetProperty("op").GetString() switch
        {
            "fs.read" => (object)new { size = 1, offset = 0, length = 1, eof = true, encoding = "utf8", content = "x" },
            "fs.list" => new { entries = Array.Empty<object>(), truncated = false },
            _ => new { size = 3 },
        }), "", false);

        async Task<JsonElement> Sent(string tool, string json)
        {
            runner.Commands.Clear();
            var r = await b.CallAsync(tool, json);
            Assert.True(r.Ok, tool + " " + r.Error?.Code);
            return Request(Assert.Single(runner.Commands));
        }

        var read = await Sent("ssh_fs_read", """{"connection":"box","action":"read","path":"/etc/hostname"}""");
        Assert.Equal(new[] {"v", "op", "path", "mode", "deny", "offset", "length"}.Order(), read.EnumerateObject().Select(p => p.Name).Order());
        Assert.Equal("fs.read", read.GetProperty("op").GetString());
        Assert.Equal("general", read.GetProperty("mode").GetString());
        Assert.Equal(FsPolicy.MaxContentBytes, read.GetProperty("length").GetInt32());
        Assert.Equal("~/site/.git", read.GetProperty("deny").EnumerateArray().Single().GetString());

        var list = await Sent("ssh_fs_read", """{"connection":"box","action":"list","path":"/"}""");
        Assert.Equal("fs.list", list.GetProperty("op").GetString());
        Assert.False(list.TryGetProperty("offset", out _));

        var write = await Sent("ssh_fs_write", """{"connection":"box","path":"~/site/index.html","content":"<p>hi é</p>\n"}""");
        Assert.Equal("fs.write", write.GetProperty("op").GetString());
        Assert.Equal("entry", write.GetProperty("mode").GetString());
        Assert.Equal("~/site", write.GetProperty("root").GetString());
        Assert.Equal("base64", write.GetProperty("encoding").GetString());
        Assert.Equal("<p>hi é</p>\n", Encoding.UTF8.GetString(Convert.FromBase64String(write.GetProperty("content").GetString()!)));

        var made = await Sent("ssh_fs_create", """{"connection":"box","action":"create_file","path":"~/site/a.txt","content":"AAEC","encoding":"base64","mode":"0644"}""");
        Assert.Equal("fs.create", made.GetProperty("op").GetString());
        Assert.Equal("0644", made.GetProperty("fmode").GetString());
        Assert.Equal("AAEC", made.GetProperty("content").GetString());
        var empty = await Sent("ssh_fs_create", """{"connection":"box","action":"create_file","path":"~/site/empty"}""");
        Assert.Equal("", empty.GetProperty("content").GetString());
        Assert.False(empty.TryGetProperty("fmode", out _));
        var dir = await Sent("ssh_fs_create", """{"connection":"box","action":"create_directory","path":"~/site/sub","mode":"0750"}""");
        Assert.True(dir.GetProperty("directory").GetBoolean());
        Assert.False(dir.TryGetProperty("content", out _));

        var replace = await Sent("ssh_fs_modify", """{"connection":"box","action":"replace_text","path":"~/site/a.conf","old":"port 80","new":"port 8080","expectedCount":1}""");
        Assert.Equal(new[] {"v", "op", "path", "mode", "root", "deny", "action", "old", "new", "expected"}.Order(), replace.EnumerateObject().Select(p => p.Name).Order());
        Assert.Equal(1, replace.GetProperty("expected").GetInt32());
        var rename = await Sent("ssh_fs_modify", """{"connection":"box","action":"rename","path":"~/site/a","to":"~/site/b"}""");
        Assert.Equal("~/site/b", rename.GetProperty("to").GetString());
        var chmod = await Sent("ssh_fs_modify", """{"connection":"box","action":"chmod","path":"~/site/a","mode":"640"}""");
        Assert.Equal("640", chmod.GetProperty("fmode").GetString());
        var append = await Sent("ssh_fs_modify", """{"connection":"box","action":"append","path":"~/site/log","content":"line\n"}""");
        Assert.Equal("line\n", Encoding.UTF8.GetString(Convert.FromBase64String(append.GetProperty("content").GetString()!)));
        var del = await Sent("ssh_fs_delete", """{"connection":"box","path":"~/site/old"}""");
        Assert.Equal(new[] {"v", "op", "path", "mode", "root", "deny"}.Order(), del.EnumerateObject().Select(p => p.Name).Order());

        // Content that would not fit in one command line is refused here, not cut off on the way: 60 000 two-byte characters are 120 000 bytes.
        runner.Commands.Clear();
        var tooBig = await b.CallAsync("ssh_fs_write", JsonSerializer.Serialize(new { connection = "box", path = "~/site/big", content = new string('é', 60_000) }));
        Assert.Equal(ErrorCodes.InvalidArgument, tooBig.Error!.Code);
        Assert.Empty(runner.Commands);
    }

    [Fact]
    public async Task A_change_asks_a_person_with_a_summary_that_names_the_size_and_a_fingerprint_of_the_content_but_not_the_content()
    {
        var (b, runner) = await ArrangeAsync(Config(new { general = new { write = "review" } }), allowAll: true);
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Ok(new { written = 26 }), "", false);
        const string secret = "password=hunter2-in-a-config";
        var pending = (await b.CallAsync("ssh_fs_write", JsonSerializer.Serialize(new { connection = "box", path = "/srv/app.conf", content = secret }))).Result!.Value.GetProperty("data");
        Assert.Equal("approval_required", pending.GetProperty("status").GetString());
        var summary = pending.GetProperty("summary").GetString()!;
        Assert.Contains("/srv/app.conf", summary);
        Assert.Contains($"{secret.Length} bytes", summary);
        Assert.Contains("sha256 ", summary);
        Assert.DoesNotContain("hunter2", summary);
        Assert.Empty(runner.Commands);
        var id = pending.GetProperty("requestId").GetString()!;
        // A change that destroys needs the person to confirm the digest of what they were shown, and only ever once.
        var digest = (await b.AdminCallAsync("admin.approvals.get", new { id })).Result!.Value.GetProperty("approval").GetProperty("digest").GetString()!;
        foreach (var scope in new[] { "remember", "hours", "pattern" })
            Assert.False((await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, scope, hours = 1, digest })).Ok, scope);
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, scope = "once", digest })).Ok);
        var done = (await b.CallAsync("approval_wait", $$"""{"requestId":"{{id}}","timeoutSeconds":5}""")).Result!.Value.GetProperty("data");
        Assert.Equal("done", done.GetProperty("status").GetString());
        Assert.Equal(secret, Encoding.UTF8.GetString(Convert.FromBase64String(Request(Assert.Single(runner.Commands)).GetProperty("content").GetString()!)));
    }

    // ---------------------------------------------------------------- what comes back

    [Fact]
    public async Task Listings_and_file_text_come_back_bounded_and_cleaned_of_what_could_hide_or_reorder_text()
    {
        var (b, runner) = await ArrangeAsync(Config(Everywhere), allowAll: true);
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Ok(new
        {
            entries = new object[]
            {
                new { name = "readme‮.txt", type = "file", size = 12, mode = "0644", mtime = 1_700_000_000 },
                new { name = "sub", type = "directory", size = (int?)null, mode = "0755", mtime = 1 },
                new { name = "weird", type = "device", size = -5, mode = "rwx", mtime = -1 },
            },
            truncated = false,
        }), "", false);
        var list = (await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"list","path":"/srv"}""")).Result!.Value.GetProperty("data").GetProperty("result");
        var entries = list.GetProperty("entries").EnumerateArray().ToArray();
        Assert.Equal("readme.txt", entries[0].GetProperty("name").GetString());
        Assert.Equal("directory", entries[1].GetProperty("type").GetString());
        Assert.Equal("other", entries[2].GetProperty("type").GetString());
        // A number that cannot be right and a mode that is not octal are dropped, not passed along.
        Assert.False(entries[2].TryGetProperty("size", out var size) && size.ValueKind != JsonValueKind.Null);
        Assert.False(entries[2].TryGetProperty("mode", out var mode) && mode.ValueKind != JsonValueKind.Null);

        runner.Reply = _ => new SshCommandResult(0, Ok(new { size = 30, offset = 0, length = 29, eof = true, encoding = "utf8", content = "line one\r\nline\ttwo\u0007‮\n" }), "", false);
        var read = (await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"/srv/notes.txt"}""")).Result!.Value.GetProperty("data").GetProperty("result");
        // Line breaks and tabs stay; control characters and direction overrides go, and the answer says it was cleaned.
        Assert.Equal("line one\r\nline\ttwo\n", read.GetProperty("content").GetString());
        Assert.True(read.GetProperty("sanitized").GetBoolean());
        Assert.True(read.GetProperty("eof").GetBoolean());

        runner.Reply = _ => new SshCommandResult(0, Ok(new { size = 100000, offset = 0, length = 4, eof = false, encoding = "base64", content = "AAEC/w==" }), "", false);
        var more = (await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"/srv/blob"}""")).Result!.Value.GetProperty("data").GetProperty("result");
        Assert.Equal("base64", more.GetProperty("encoding").GetString());
        Assert.Contains("offset 4", more.GetProperty("note").GetString());

        // An answer that does not fit its shape is refused rather than passed along.
        foreach (var bad in new object[] { new { size = 1, offset = 0, length = 1, eof = true, encoding = "latin1", content = "x" }, new { size = 1, offset = 0, length = 1, eof = true, encoding = "base64", content = "***" },
                     new { size = 1, offset = 0, length = FsPolicy.MaxContentBytes + 1, eof = true, encoding = "utf8", content = "x" }, new { surprise = true }, new { size = 1, offset = 0, length = 1, eof = true, encoding = "utf8" } })
        {
            runner.Reply = _ => new SshCommandResult(0, Ok(bad), "", false);
            Assert.Equal(ErrorCodes.ResponseRejected, (await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"/srv/blob"}""")).Error!.Code);
        }
    }

    [Theory]
    [InlineData("bad_path", ErrorCodes.InvalidArgument, ErrorCodes.InvalidArgument)]
    [InlineData("outside_scope", ErrorCodes.PolicyDenied, ErrorCodes.PolicyDenied)]
    [InlineData("protected", ErrorCodes.PolicyDenied, ErrorCodes.PolicyDenied)]
    [InlineData("denied", ErrorCodes.PolicyDenied, ErrorCodes.PolicyDenied)]
    [InlineData("is_link", ErrorCodes.PolicyDenied, ErrorCodes.PolicyDenied)]
    [InlineData("hard_link", ErrorCodes.PolicyDenied, ErrorCodes.PolicyDenied)]
    [InlineData("permission", ErrorCodes.PolicyDenied, ErrorCodes.PolicyDenied)]
    [InlineData("not_found", ErrorCodes.NotFound, ErrorCodes.NotFound)]
    [InlineData("exists", ErrorCodes.PreconditionFailed, ErrorCodes.PreconditionFailed)]
    [InlineData("not_empty", ErrorCodes.PreconditionFailed, ErrorCodes.PreconditionFailed)]
    [InlineData("not_file", ErrorCodes.PreconditionFailed, ErrorCodes.PreconditionFailed)]
    [InlineData("not_dir", ErrorCodes.PreconditionFailed, ErrorCodes.PreconditionFailed)]
    [InlineData("not_text", ErrorCodes.PreconditionFailed, ErrorCodes.PreconditionFailed)]
    [InlineData("count_mismatch", ErrorCodes.PreconditionFailed, ErrorCodes.PreconditionFailed)]
    [InlineData("too_large", ErrorCodes.PreconditionFailed, ErrorCodes.PreconditionFailed)]
    [InlineData("bad_mode", ErrorCodes.PreconditionFailed, ErrorCodes.PreconditionFailed)]
    [InlineData("io_error", ErrorCodes.TargetUnavailable, ErrorCodes.OutcomeUnknown)]
    [InlineData("unsupported", ErrorCodes.CapabilityUnavailable, ErrorCodes.CapabilityUnavailable)]
    [InlineData("something_new", ErrorCodes.ResponseRejected, ErrorCodes.OutcomeUnknown)]
    public async Task A_refusal_from_the_helper_is_one_of_a_closed_set_of_errors_and_a_failed_change_is_never_retried(string helperCode, string forRead, string forChange)
    {
        var (b, runner) = await ArrangeAsync(Config(Everywhere), allowAll: true);
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(3, Refused(helperCode), "", false);
        var read = await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"stat","path":"/srv/a"}""");
        Assert.Equal(forRead, read.Error!.Code);
        Assert.Single(runner.Commands);
        runner.Commands.Clear();
        var change = await b.CallAsync("ssh_fs_delete", """{"connection":"box","path":"/srv/a"}""");
        Assert.Equal(forChange, change.Error!.Code);
        Assert.Single(runner.Commands);
    }

    [Fact]
    public async Task A_change_whose_answer_never_came_is_outcome_unknown_and_a_read_is_not()
    {
        var (b, runner) = await ArrangeAsync(Config(Everywhere), allowAll: true);
        await using var _b = b;
        const string change = """{"connection":"box","action":"append","path":"/srv/log","content":"x"}""";
        runner.Reply = _ => throw new ToolException(ErrorCodes.Timeout);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_fs_modify", change)).Error!.Code);
        runner.Reply = _ => throw new ToolException(ErrorCodes.TargetUnavailable);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_fs_modify", change)).Error!.Code);
        runner.Reply = _ => new SshCommandResult(0, "not json", "", false);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_fs_modify", change)).Error!.Code);
        runner.Reply = _ => new SshCommandResult(0, Ok(new { appended = "many" }), "", false);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_fs_modify", change)).Error!.Code);
        // The credential and the host key are checked before anything is sent: those are reported as they are.
        runner.Reply = _ => throw new ToolException(ErrorCodes.TrustFailure);
        Assert.Equal(ErrorCodes.TrustFailure, (await b.CallAsync("ssh_fs_modify", change)).Error!.Code);
        Assert.Equal(ErrorCodes.Timeout, (await ReadWithTimeoutAsync(b, runner)).Error!.Code);
        // An older helper that does not know the operation refuses it as a bad request: nothing ran, and that is said so.
        runner.Reply = _ => new SshCommandResult(2, """{"v":1,"helper":"2.0.0","error":"bad_request"}""", "", false);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.CallAsync("ssh_fs_modify", change)).Error!.Code);
        runner.Reply = _ => new SshCommandResult(0, Ok(new { appended = 1 }), "", false);
        var done = (await b.CallAsync("ssh_fs_modify", change)).Result!.Value.GetProperty("data").GetProperty("result");
        Assert.True(done.GetProperty("ok").GetBoolean());
        Assert.Equal(1, done.GetProperty("appended").GetInt64());
    }

    private static async Task<IpcResponse> ReadWithTimeoutAsync(TestBroker b, RecordingRunner runner)
    {
        runner.Reply = _ => throw new ToolException(ErrorCodes.Timeout);
        return await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"stat","path":"/srv/a"}""");
    }

    // ---------------------------------------------------------------- tools

    [Fact]
    public async Task The_file_tools_are_offered_only_for_the_actions_that_have_a_setting_and_ssh_files_says_where()
    {
        var (b, _) = await ArrangeAsync(Config(new
        {
            general = new { read = "review" },
            entries = new[] { new { path = "~/site", read = "allow", write = "allow" } },
            deny = new[] { "~/site/.env" },
        }));
        await using var _b = b;
        await using var c = await b.AgentAsync();
        var names = (await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()).ToArray();
        Assert.Contains("ssh_fs_read", names);
        Assert.Contains("ssh_fs_write", names);
        Assert.Contains("ssh_files", names);
        Assert.Contains("ssh_permissions", names);
        foreach (var off in new[] { "ssh_fs_create", "ssh_fs_modify", "ssh_fs_delete", "ssh_system_resources", "ssh_docker_read" })
            Assert.DoesNotContain(off, names);

        var files = (await b.CallAsync("ssh_files", "{}")).Result!.Value.GetProperty("data");
        var connection = files.GetProperty("connections").EnumerateArray().Single();
        Assert.Equal("box", connection.GetProperty("id").GetString());
        var settings = connection.GetProperty("settings");
        Assert.False(settings.GetProperty("allowEverything").GetBoolean());
        Assert.Equal("review", settings.GetProperty("general").GetProperty("read").GetString());
        Assert.Equal("off", settings.GetProperty("general").GetProperty("write").GetString());
        // Only the actions the agent holds a tool for are named.
        Assert.False(settings.GetProperty("general").TryGetProperty("delete", out _));
        var entry = settings.GetProperty("entries").EnumerateArray().Single();
        Assert.Equal("~/site", entry.GetProperty("path").GetString());
        Assert.Equal("allow", entry.GetProperty("actions").GetProperty("read").GetString());
        Assert.Equal("allow", entry.GetProperty("actions").GetProperty("write").GetString());
        Assert.Equal("~/site/.env", settings.GetProperty("neverTouch").EnumerateArray().Single().GetString());
        Assert.Contains("~/.ssh", settings.GetProperty("protectedPaths").GetProperty("cannotBeRead").EnumerateArray().Select(x => x.GetString()));
        Assert.Contains("~/.bashrc", settings.GetProperty("protectedPaths").GetProperty("cannotBeChanged").EnumerateArray().Select(x => x.GetString()));
        Assert.Equal(FsPolicy.MaxContentBytes, settings.GetProperty("limits").GetProperty("contentBytes").GetInt32());
        // Nothing about the host or the credential is in it.
        var text = files.GetRawText();
        Assert.DoesNotContain("192.0.2.50", text);
        Assert.DoesNotContain(Fingerprint, text);
        Assert.DoesNotContain("synthetic-private-key", text);

        var rows = (await b.CallAsync("ssh_permissions", "{}")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single().GetProperty("operations").EnumerateArray()
            .ToDictionary(o => o.GetProperty("tool").GetString()!);
        Assert.True(rows["ssh_fs_read"].GetProperty("dependsOnPath").GetBoolean());
        Assert.Equal("files", rows["ssh_fs_read"].GetProperty("class").GetString());

        // A connection that does not exist and one the agent may not use look the same.
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("ssh_files", """{"connection":"nothing"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("ssh_files", """{"connection":"box","extra":1}""")).Error!.Code);
    }

    [Fact]
    public async Task An_agent_without_a_file_permission_is_not_offered_the_tools_or_told_about_them()
    {
        var (b, _) = await ArrangeAsync(Config(Everywhere), operation: "exec");
        await using var _b = b;
        await using var c = await b.AgentAsync();
        var names = (await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()).ToArray();
        Assert.DoesNotContain("ssh_files", names);
        Assert.DoesNotContain("ssh_fs_read", names);
        // A tool that is not offered cannot be called, whatever the connection.
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("ssh_files", """{"connection":"box"}""")).Error!.Code);

        var (d, _) = await ArrangeAsync(Config(Everywhere), operation: "fs_read");
        await using var _d = d;
        var files = (await d.CallAsync("ssh_files", "{}")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single();
        Assert.Equal(["read"], files.GetProperty("settings").GetProperty("general").EnumerateObject().Select(p => p.Name).ToArray());
        Assert.Equal(["read"], files.GetProperty("yourPermission").EnumerateObject().Select(p => p.Name).ToArray());
    }

    [Fact]
    public async Task The_settings_cannot_be_saved_in_a_form_the_helper_could_not_be_sent()
    {
        var runner = new RecordingRunner();
        await using var b = new TestBroker(sshCommands: runner);
        async Task<bool> Saves(object files, string mode = "strict")
        {
            var config = Config(files);
            config["mode"] = mode;
            return (await b.AdminCallAsync("admin.connections.create", new { id = "t" + Guid.NewGuid().ToString("N")[..8], type = "ssh", name = "T", config, secretBase64 = Convert.ToBase64String("k"u8.ToArray()) })).Ok;
        }
        Assert.True(await Saves(Everywhere));
        Assert.False(await Saves(Everywhere, "standard"));
        // Too much never-touch text to travel with every request.
        Assert.False(await Saves(new { deny = Enumerable.Range(0, 40).Select(i => "/srv/" + new string((char)('a' + i % 26), 250) + i).ToArray() }));
        Assert.True(await Saves(new { deny = Enumerable.Range(0, 40).Select(i => "/srv/d" + i).ToArray().Take(40).ToArray().Take(10).ToArray() }));
        Assert.False(await Saves(new { entries = new[] { new { path = "relative", read = "allow" } } }));
        Assert.False(await Saves(new { entries = new[] { new { path = "/", read = "allow" } } }));
        Assert.False(await Saves(new { entries = new[] { new { path = "~/a/../b", read = "allow" } } }));
        Assert.False(await Saves(new { general = new { read = "yes" } }));
        Assert.False(await Saves(new { entries = new object[] { new { path = "~/a", read = "allow" }, new { path = "~/a", write = "allow" } } }));
    }
}

/// <summary>Runs the helper's file tests on the local Ubuntu WSL instance: confinement, links, hard links, pipes, floors, races and the real entry point.</summary>
public class TargetHelperFileTests
{
    [Fact]
    public async Task The_helper_keeps_every_file_request_inside_what_it_was_told_on_linux()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var repo = SshFixture.ToWsl(root);
        (int Code, string Output) result;
        try { result = await SshFixture.WslAsync("-d", "Ubuntu", "--", "python3", "-I", repo + "/tests/fixtures/helper_fs_tests.py", repo); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or IOException) { Assert.Skip("WSL is not available"); return; }
        if (result.Code is not (0 or 1)) Assert.Skip($"WSL helper tests could not run (exit {result.Code})");
        Assert.DoesNotContain("FAIL ", result.Output);
        Assert.Contains("RESULT: 0 failure(s)", result.Output);
    }
}

/// <summary>The file tools against a real sshd and the real helper: a request goes out over SSH under the forced-command key and the files on the Linux side change as asked.</summary>
[Collection("ssh-fixture")]
public sealed class SshFilesFixtureTests(SshFixture fixture)
{
    private SshFixture.Info Need()
    {
        if (fixture.Value is null) Assert.Skip(fixture.Unavailable ?? "SSH fixture unavailable");
        if (string.IsNullOrEmpty(fixture.Value.ExecHelper)) Assert.Skip("the fixture has no exec helper");
        return fixture.Value;
    }

    private static async Task<string> Wsl(string script)
    {
        var (_, output) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "sh", "-c", script);
        return output.Trim();
    }

    [Fact]
    public async Task Files_are_created_read_changed_and_deleted_on_the_host_inside_one_area_and_nothing_leads_out_of_it()
    {
        var f = Need();
        var dir = "/tmp/pbfs-" + Guid.NewGuid().ToString("N")[..12];
        await Wsl($"mkdir -p {dir}/area {dir}/outside && echo outside-secret > {dir}/outside/secret.txt && ln -s {dir}/outside {dir}/area/link && ln -s {dir}/outside/secret.txt {dir}/area/linkfile");
        try
        {
            await using var b = new TestBroker(o => { o.ConnectDeadlineSeconds = 5; });
            b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
            var created = await b.AdminCallAsync("admin.connections.create", new
            {
                id = "box", type = "ssh", name = "Fixture", secretBase64 = Convert.ToBase64String(Encoding.ASCII.GetBytes(f.ExecKey)),
                config = new
                {
                    address = f.Address, port = f.Port, username = f.Username, fingerprint = f.HostKeyFingerprint, mode = "strict", helper = f.ExecHelper,
                    files = new { entries = new[] { new { path = dir + "/area", create = "allow", write = "allow", modify = "allow", delete = "allow", read = "allow" } } },
                },
            });
            Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
            Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
            Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = TestBroker.AgentPrincipal, connectionId = "box", operation = "*", mode = "allow", allowAll = true })).Ok);

            async Task<JsonElement> Result(string tool, object args)
            {
                var node = JsonSerializer.SerializeToNode(args, StrictJson.Output)!.AsObject();
                node["connection"] = "box";
                var r = await b.CallAsync(tool, node.ToJsonString());
                Assert.True(r.Ok, tool + " " + node.ToJsonString() + " " + JsonSerializer.Serialize(r.Error));
                return r.Result!.Value.GetProperty("data").GetProperty("result");
            }
            async Task<string?> Code(string tool, object args)
            {
                var node = JsonSerializer.SerializeToNode(args, StrictJson.Output)!.AsObject();
                node["connection"] = "box";
                return (await b.CallAsync(tool, node.ToJsonString())).Error?.Code;
            }

            var test = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
            Assert.True(test.GetProperty("ok").GetBoolean(), test.GetRawText());

            // Create, read back, replace, edit, rename, change the mode, list and delete.
            Assert.Equal("file", (await Result("ssh_fs_create", new { action = "create_file", path = dir + "/area/a.txt", content = "one two one\n", mode = "0640" })).GetProperty("created").GetString());
            Assert.Equal(ErrorCodes.PreconditionFailed, await Code("ssh_fs_create", new { action = "create_file", path = dir + "/area/a.txt", content = "again" }));
            var read = await Result("ssh_fs_read", new { action = "read", path = dir + "/area/a.txt" });
            Assert.Equal("one two one\n", read.GetProperty("content").GetString());
            Assert.True(read.GetProperty("eof").GetBoolean());
            Assert.Equal("0640", (await Result("ssh_fs_read", new { action = "stat", path = dir + "/area/a.txt" })).GetProperty("entry").GetProperty("mode").GetString());
            Assert.Equal(2, (await Result("ssh_fs_modify", new { action = "replace_text", path = dir + "/area/a.txt", old = "one", @new = "1", expectedCount = 2 })).GetProperty("replaced").GetInt32());
            Assert.Equal(ErrorCodes.PreconditionFailed, await Code("ssh_fs_modify", new { action = "replace_text", path = dir + "/area/a.txt", old = "1", @new = "x", expectedCount = 5 }));
            await Result("ssh_fs_modify", new { action = "append", path = dir + "/area/a.txt", content = "three\n" });
            await Result("ssh_fs_write", new { path = dir + "/area/a.txt", content = "replaced \u00e9\n" });
            Assert.Equal("replaced \u00e9", await Wsl($"cat {dir}/area/a.txt"));
            Assert.Equal("640", await Wsl($"stat -c %a {dir}/area/a.txt"));
            await Result("ssh_fs_modify", new { action = "rename", path = dir + "/area/a.txt", to = dir + "/area/b.txt" });
            await Result("ssh_fs_modify", new { action = "chmod", path = dir + "/area/b.txt", mode = "0600" });
            Assert.Equal("600", await Wsl($"stat -c %a {dir}/area/b.txt"));
            Assert.Equal("directory", (await Result("ssh_fs_create", new { action = "create_directory", path = dir + "/area/sub" })).GetProperty("created").GetString());
            var names = (await Result("ssh_fs_read", new { action = "list", path = dir + "/area" })).GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToArray();
            Assert.Contains("b.txt", names);
            Assert.Contains("sub", names);
            await Result("ssh_fs_create", new { action = "create_file", path = dir + "/area/sub/inner.txt", content = "x" });
            Assert.Equal(ErrorCodes.PreconditionFailed, await Code("ssh_fs_delete", new { path = dir + "/area/sub" }));
            await Result("ssh_fs_delete", new { path = dir + "/area/sub/inner.txt" });
            await Result("ssh_fs_delete", new { path = dir + "/area/sub" });
            await Result("ssh_fs_delete", new { path = dir + "/area/b.txt" });
            // Only the two links the test made are left, and no temporary file of the helper.
            Assert.Equal(["link", "linkfile"], (await Wsl($"ls -A {dir}/area")).Split((char)10, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));


            // Nothing leads out of the area: a link to a folder or to a file, a path outside, a protected path, and a change where only reading is allowed.
            Assert.Equal(ErrorCodes.PolicyDenied, await Code("ssh_fs_read", new { action = "read", path = dir + "/area/linkfile" }));
            Assert.Equal(ErrorCodes.PolicyDenied, await Code("ssh_fs_create", new { action = "create_file", path = dir + "/area/link/planted", content = "x" }));
            Assert.Equal(ErrorCodes.PolicyDenied, await Code("ssh_fs_write", new { path = dir + "/outside/secret.txt", content = "x" }));
            Assert.Equal(ErrorCodes.PolicyDenied, await Code("ssh_fs_read", new { action = "read", path = "~/.ssh/authorized_keys" }));
            Assert.Equal(ErrorCodes.PolicyDenied, await Code("ssh_fs_delete", new { path = "~/.bashrc" }));
            Assert.Equal("outside-secret", await Wsl($"cat {dir}/outside/secret.txt"));
            Assert.Equal("", await Wsl($"ls {dir}/outside | grep -v secret.txt || true"));
            // Nothing outside the area is readable either, because no setting covers it.
            Assert.Equal(ErrorCodes.PolicyDenied, await Code("ssh_fs_read", new { action = "read", path = dir + "/outside/secret.txt" }));
        }
        finally
        {
            await Wsl($"rm -rf {dir}");
        }
    }
}
