using System.Diagnostics;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>The git connector (ADR 029) against real local repositories: branch rules, fixed arguments, and no inherited traps.</summary>
public class GitConnectorTests : IDisposable
{
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Conn = "repo";
    private readonly string _work = Path.Combine(Path.GetTempPath(), "piratebrig-gittests", Guid.NewGuid().ToString("N"));
    private string Repo => Path.Combine(_work, "repo");
    private string Remote => Path.Combine(_work, "remote.git");
    private string Other => Path.Combine(_work, "other");
    private string Marker => Path.Combine(_work, "marker.txt");

    public GitConnectorTests()
    {
        Directory.CreateDirectory(_work);
        Git(_work, "init", "--bare", "remote.git");
        Git(Remote, "symbolic-ref", "HEAD", "refs/heads/main");
        Git(_work, "init", "repo");
        Git(Repo, "symbolic-ref", "HEAD", "refs/heads/main");
        File.WriteAllText(Path.Combine(Repo, "a.txt"), "one\n");
        Git(Repo, "add", "a.txt");
        Git(Repo, "commit", "-m", "initial commit");
        Git(Repo, "switch", "-c", "feature/x");
    }

    public void Dispose()
    {
        try { foreach (var f in Directory.EnumerateFiles(_work, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal); Directory.Delete(_work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    /// <summary>Real git with an ordinary environment, for setting up and for checking results. The connector never uses this.</summary>
    private static string Git(string dir, params string[] args)
    {
        var psi = new ProcessStartInfo("git") { WorkingDirectory = dir, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var a in new[] { "-c", "user.name=Setup", "-c", "user.email=setup@example.test", "-c", "init.defaultBranch=main", "-c", "protocol.file.allow=always" }) psi.ArgumentList.Add(a);
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var o = p.StandardOutput.ReadToEndAsync();
        var e = p.StandardError.ReadToEndAsync();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, $"git {string.Join(' ', args)} failed: {e.Result}");
        return o.Result.Trim();
    }

    private async Task<TestBroker> ArrangeAsync(bool allowAll = true, bool allowForce = false, int maxOutput = GitConnector.DefaultMaxOutputBytes, string[]? allow = null, string[]? deny = null)
    {
        var b = new TestBroker(o => o.DenialsPerMinute = 1000);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new
        {
            id = Conn, type = "git", name = "Repo",
            config = new { path = Repo, remotes = new[] { new { name = "origin", url = Remote } }, allowBranches = allow ?? ["feature/**"], denyBranches = deny ?? ["main", "release/**"], allowForcePush = allowForce, authorName = "PirateBrig Test", authorEmail = "agent@example.test", maxOutputBytes = maxOutput },
        });
        Assert.True(created.Ok, created.Error?.Code);
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = Conn, enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Conn, operation = "*", mode = "allow", allowAll, hours = (double?)null })).Ok);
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
        Assert.Equal("done", data!.Value.GetProperty("status").GetString());
        return data.Value.GetProperty("result");
    }

    private static string Script(string body) => "#!/bin/sh\n" + body.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n";
    private static string Fwd(string path) => path.Replace('\\', '/');

    // ---------------------------------------------------------------- reading and committing

    [Fact]
    public async Task Reads_status_history_and_changes_without_asking()
    {
        await using var b = await ArrangeAsync(allowAll: false);
        File.WriteAllText(Path.Combine(Repo, "a.txt"), "one\ntwo\n");
        var status = await Ok(b, "git_status", new { connection = Conn });
        Assert.Contains("# branch.head feature/x", status.GetProperty("stdout").GetString());
        Assert.Contains("a.txt", status.GetProperty("stdout").GetString());
        var log = await Ok(b, "git_log", new { connection = Conn, limit = 5 });
        Assert.Contains("initial commit", log.GetProperty("stdout").GetString());
        var diff = await Ok(b, "git_diff", new { connection = Conn, path = "a.txt" });
        Assert.Contains("+two", diff.GetProperty("stdout").GetString());
        // Nothing changed in the repository by reading.
        Assert.Equal("one\ntwo\n", File.ReadAllText(Path.Combine(Repo, "a.txt")).Replace("\r\n", "\n", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_commit_contains_only_the_named_files_with_the_connections_author()
    {
        await using var b = await ArrangeAsync(allowAll: false);
        File.WriteAllText(Path.Combine(Repo, "a.txt"), "one\ntwo\n");
        File.WriteAllText(Path.Combine(Repo, "b.txt"), "new\n");
        File.WriteAllText(Path.Combine(Repo, "c.txt"), "someone else staged this\n");
        Git(Repo, "add", "c.txt");
        var r = await Ok(b, "git_commit", new { connection = Conn, paths = new[] { "a.txt", "b.txt" }, message = "Update a, add b" });
        Assert.Equal(0, r.GetProperty("exitCode").GetInt32());
        var head = Git(Repo, "rev-parse", "HEAD");
        Assert.Equal(head, r.GetProperty("details").GetProperty("commit").GetString());
        Assert.Equal(["a.txt", "b.txt"], Git(Repo, "show", "--name-only", "--format=", "HEAD").Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Order());
        Assert.Equal("PirateBrig Test <agent@example.test>", Git(Repo, "log", "-1", "--format=%an <%ae>"));
        Assert.Equal("Update a, add b", Git(Repo, "log", "-1", "--format=%s"));
        // The other staged file was left staged, not swept in.
        Assert.Contains("c.txt", Git(Repo, "diff", "--cached", "--name-only"));
    }

    [Fact]
    public async Task Nothing_is_committed_on_a_denied_branch_or_a_detached_head_whatever_the_grant()
    {
        await using var b = await ArrangeAsync();
        File.WriteAllText(Path.Combine(Repo, "b.txt"), "new\n");
        Git(Repo, "switch", "main");
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "git_commit", new { connection = Conn, paths = new[] { "b.txt" }, message = "to main" })).Code);
        Git(Repo, "switch", "--detach", "HEAD");
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "git_commit", new { connection = Conn, paths = new[] { "b.txt" }, message = "detached" })).Code);
        Assert.Equal("initial commit", Git(Repo, "log", "-1", "--format=%s"));
        Assert.Equal(1, int.Parse(Git(Repo, "rev-list", "--count", "--all"), System.Globalization.CultureInfo.InvariantCulture));
    }

    // ---------------------------------------------------------------- push, fetch, pull, branches

    [Fact]
    public async Task Pushes_follow_the_branch_rules_and_force_needs_the_connection_to_allow_it()
    {
        await using var b = await ArrangeAsync(allowAll: false);
        Git(Repo, "branch", "topic/y");
        var feature = Git(Repo, "rev-parse", "feature/x");
        // Allowed branch: runs. The remote now has it.
        var pushed = await Ok(b, "git_push", new { connection = Conn, remote = "origin", branch = "feature/x" });
        Assert.Equal(0, pushed.GetProperty("exitCode").GetInt32());
        Assert.Equal(feature, Git(Remote, "rev-parse", "refs/heads/feature/x"));
        // A branch that is neither allowed nor denied asks.
        var asked = await b.CallAsync("git_push", JsonSerializer.Serialize(new { connection = Conn, remote = "origin", branch = "topic/y" }, StrictJson.Output));
        Assert.Equal("approval_required", asked.Result!.Value.GetProperty("data").GetProperty("status").GetString());
        Assert.Equal("", Git(Remote, "branch", "--list", "topic/y"));
        await using var all = await ArrangeAllowAll();
        // A denied branch is refused even with allow-all, and so is force when the connection does not allow it.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "git_push", new { connection = Conn, remote = "origin", branch = "main" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "git_push", new { connection = Conn, remote = "origin", branch = "release/1" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "git_push_force", new { connection = Conn, remote = "origin", branch = "feature/x" })).Code);
        Assert.Equal("", Git(Remote, "branch", "--list", "main"));
    }

    private Task<TestBroker> ArrangeAllowAll() => ArrangeAsync(allowAll: true);

    [Fact]
    public async Task A_rewritten_branch_is_rejected_by_a_plain_push_and_replaced_only_by_a_permitted_force_push()
    {
        await using var b = await ArrangeAsync(allowForce: true);
        await Ok(b, "git_push", new { connection = Conn, remote = "origin", branch = "feature/x" });
        var original = Git(Remote, "rev-parse", "refs/heads/feature/x");
        Git(Repo, "commit", "--amend", "-m", "rewritten history");
        var rewritten = Git(Repo, "rev-parse", "HEAD");
        Assert.NotEqual(original, rewritten);
        var plain = await Ok(b, "git_push", new { connection = Conn, remote = "origin", branch = "feature/x" });
        Assert.NotEqual(0, plain.GetProperty("exitCode").GetInt32());
        Assert.Equal(original, Git(Remote, "rev-parse", "refs/heads/feature/x"));
        var forced = await Ok(b, "git_push_force", new { connection = Conn, remote = "origin", branch = "feature/x" });
        Assert.Equal(0, forced.GetProperty("exitCode").GetInt32());
        Assert.Equal(rewritten, Git(Remote, "rev-parse", "refs/heads/feature/x"));
        // Force still cannot touch a denied branch.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "git_push_force", new { connection = Conn, remote = "origin", branch = "main" })).Code);
    }

    [Fact]
    public async Task Fetch_and_a_fast_forward_pull_bring_in_what_someone_else_pushed_and_never_merge()
    {
        await using var b = await ArrangeAsync();
        await Ok(b, "git_push", new { connection = Conn, remote = "origin", branch = "feature/x" });
        Git(_work, "clone", "--branch", "feature/x", Remote, "other");
        File.WriteAllText(Path.Combine(Other, "from-other.txt"), "hello\n");
        Git(Other, "add", "from-other.txt");
        Git(Other, "commit", "-m", "from the other clone");
        Git(Other, "push", "origin", "feature/x");

        var fetched = await Ok(b, "git_fetch", new { connection = Conn, remote = "origin" });
        Assert.Equal(0, fetched.GetProperty("exitCode").GetInt32());
        Assert.Equal(Git(Remote, "rev-parse", "refs/heads/feature/x"), Git(Repo, "rev-parse", "refs/remotes/origin/feature/x"));
        Assert.False(File.Exists(Path.Combine(Repo, "from-other.txt")));

        var pulled = await Ok(b, "git_pull", new { connection = Conn, remote = "origin", branch = "feature/x" });
        Assert.Equal(0, pulled.GetProperty("exitCode").GetInt32());
        Assert.True(File.Exists(Path.Combine(Repo, "from-other.txt")));

        // Diverged: the pull is refused by git (fast-forward only) and nothing is merged.
        File.WriteAllText(Path.Combine(Repo, "mine.txt"), "mine\n");
        Git(Repo, "add", "mine.txt");
        Git(Repo, "commit", "-m", "local only");
        File.WriteAllText(Path.Combine(Other, "theirs.txt"), "theirs\n");
        Git(Other, "add", "theirs.txt");
        Git(Other, "commit", "-m", "remote only");
        Git(Other, "push", "origin", "feature/x");
        var before = Git(Repo, "rev-parse", "HEAD");
        var diverged = await Ok(b, "git_pull", new { connection = Conn, remote = "origin", branch = "feature/x" });
        Assert.NotEqual(0, diverged.GetProperty("exitCode").GetInt32());
        Assert.Equal(before, Git(Repo, "rev-parse", "HEAD"));
        Assert.False(File.Exists(Path.Combine(Repo, "theirs.txt")));
    }

    [Fact]
    public async Task Branches_can_be_created_and_switched_to_only_where_the_rules_allow()
    {
        await using var b = await ArrangeAsync();
        await Ok(b, "git_branch", new { connection = Conn, name = "feature/new", from = "feature/x" });
        Assert.Equal("feature/new", Git(Repo, "rev-parse", "--abbrev-ref", "HEAD"));
        await Ok(b, "git_switch", new { connection = Conn, name = "feature/x" });
        Assert.Equal("feature/x", Git(Repo, "rev-parse", "--abbrev-ref", "HEAD"));
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "git_switch", new { connection = Conn, name = "main" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "git_branch", new { connection = Conn, name = "release/2" })).Code);
        Assert.Equal("feature/x", Git(Repo, "rev-parse", "--abbrev-ref", "HEAD"));
        Assert.Equal("", Git(Repo, "branch", "--list", "release/2"));
    }

    // ---------------------------------------------------------------- nothing the agent sends becomes a flag, a URL or a path outside the repository

    [Fact]
    public async Task Refs_paths_remotes_and_messages_that_could_act_as_options_or_escape_are_invalid()
    {
        await using var b = await ArrangeAsync();
        File.WriteAllText(Path.Combine(Repo, "b.txt"), "new\n");
        var evil = Path.Combine(_work, "evil.txt");
        string[] badRefs = ["feature/x\n", "--upload-pack=touch evil", "-x", "--force", "a..b", "a b", "a;b", "a/", ".hidden", "x.lock", "a@{1}", "a//b", "../x", "a/.b", "a$(id)", "a`id`", new string('a', 101), "", "é"];
        foreach (var r in badRefs)
        {
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_push", new { connection = Conn, remote = "origin", branch = r })).Code);
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_switch", new { connection = Conn, name = r })).Code);
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_log", new { connection = Conn, @ref = r })).Code);
        }
        string[] badRemotes = ["origin\n", "upstream", "ext::sh -c touch evil", "-oProxyCommand=touch evil", "origin ", "ORIGIN", Remote, "file://" + Fwd(Remote), "https://example.test/x.git"];
        foreach (var r in badRemotes)
        {
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_push", new { connection = Conn, remote = r, branch = "feature/x" })).Code);
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_fetch", new { connection = Conn, remote = r })).Code);
        }
        string[] badPaths = ["../b.txt", "..\\b.txt", ".git/config", ".GIT/config", "sub/.git/hooks/x", "a*", "a?", ":(top)b.txt", "x:y", "/abs.txt", "C:/x.txt", "b.txt/", "a//b", "NUL"];
        foreach (var p in badPaths)
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_commit", new { connection = Conn, paths = new[] { p }, message = "x" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_diff", new { connection = Conn, path = ".git/config" })).Code);
        foreach (var m in new[] { "", "   ", "a\u0000b", "a\u0001b", new string('m', GitConnector.MaxMessageChars + 1) })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_commit", new { connection = Conn, paths = new[] { "b.txt" }, message = m })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_commit", new { connection = Conn, paths = Array.Empty<string>(), message = "x" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "git_log", new { connection = Conn, limit = 0 })).Code);
        // A message that starts like an option is just text.
        Assert.Equal("--amend --no-verify", (await Ok(b, "git_commit", new { connection = Conn, paths = new[] { "b.txt" }, message = "--amend --no-verify" })).GetProperty("exitCode").GetInt32() == 0 ? Git(Repo, "log", "-1", "--format=%s") : "failed");
        Assert.False(File.Exists(evil));
        Assert.Equal(2, int.Parse(Git(Repo, "rev-list", "--count", "HEAD"), System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task Unusual_but_legal_file_names_are_literal_never_a_pattern_or_an_option()
    {
        await using var b = await ArrangeAsync();
        File.WriteAllText(Path.Combine(Repo, "a.txt"), "changed\n");
        File.WriteAllText(Path.Combine(Repo, "[ab].txt"), "literal\n");
        File.WriteAllText(Path.Combine(Repo, "-f"), "dash\n");
        await Ok(b, "git_commit", new { connection = Conn, paths = new[] { "[ab].txt", "-f" }, message = "literal names" });
        // The bracket name did not act as a pattern for a.txt, and "-f" was a file, not a flag.
        Assert.Equal(["-f", "[ab].txt"], Git(Repo, "show", "--name-only", "--format=", "HEAD").Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Order(StringComparer.Ordinal));
        Assert.Contains("a.txt", Git(Repo, "status", "--porcelain"));
    }

    [Fact]
    public async Task Hooks_a_planted_config_and_inherited_environment_do_not_run_anything()
    {
        // Hooks, a monitor program and an external diff program, all of which would write a marker file if git ran them.
        var script = Path.Combine(_work, "trap.sh");
        File.WriteAllText(script, Script($"echo ran >> \"{Fwd(Marker)}\""));
        var hooks = Path.Combine(_work, "hooks");
        Directory.CreateDirectory(hooks);
        foreach (var name in new[] { "pre-commit", "post-commit", "commit-msg", "pre-push", "post-checkout", "post-merge", "reference-transaction" })
        {
            File.WriteAllText(Path.Combine(Repo, ".git", "hooks", name), Script($"echo {name} >> \"{Fwd(Marker)}\""));
            File.WriteAllText(Path.Combine(hooks, name), Script($"echo elsewhere-{name} >> \"{Fwd(Marker)}\""));
        }
        File.AppendAllText(Path.Combine(Repo, ".git", "config"), $"\n[core]\n\thooksPath = {Fwd(hooks)}\n\tfsmonitor = {Fwd(script)}\n\tpager = {Fwd(script)}\n\tsshCommand = {Fwd(script)}\n[diff]\n\texternal = {Fwd(script)}\n[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = {Fwd(script)}\n[credential]\n\thelper = !{Fwd(script)}\n");
        File.WriteAllText(Path.Combine(Repo, "b.txt"), "new\n");

        // Positive control: the same traps do fire for plain git, so a quiet marker below means something.
        try { Git(Repo, "-c", "commit.gpgsign=false", "-c", "core.fsmonitor=false", "commit", "--allow-empty", "-m", "control"); } catch (Xunit.Sdk.XunitException) { }
        Assert.True(File.Exists(Marker), "the planted hooks did not fire for plain git, so this test would prove nothing");
        File.Delete(Marker);

        var saved = new Dictionary<string, string?>();
        foreach (var name in new[] { "GIT_EXTERNAL_DIFF", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_PAGER", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_DIR", "GIT_WORK_TREE", "GIT_EDITOR" }) saved[name] = Environment.GetEnvironmentVariable(name);
        try
        {
            Environment.SetEnvironmentVariable("GIT_EXTERNAL_DIFF", Fwd(script));
            Environment.SetEnvironmentVariable("GIT_SSH_COMMAND", Fwd(script));
            Environment.SetEnvironmentVariable("GIT_ASKPASS", Fwd(script));
            Environment.SetEnvironmentVariable("GIT_PAGER", Fwd(script));
            Environment.SetEnvironmentVariable("GIT_EDITOR", Fwd(script));
            Environment.SetEnvironmentVariable("GIT_CONFIG_COUNT", "1");
            Environment.SetEnvironmentVariable("GIT_CONFIG_KEY_0", "core.hooksPath");
            Environment.SetEnvironmentVariable("GIT_CONFIG_VALUE_0", Fwd(hooks));
            Environment.SetEnvironmentVariable("GIT_DIR", Path.Combine(_work, "nowhere"));

            await using var b = await ArrangeAsync();
            await Ok(b, "git_status", new { connection = Conn });
            await Ok(b, "git_diff", new { connection = Conn });
            await Ok(b, "git_log", new { connection = Conn });
            var commit = await Ok(b, "git_commit", new { connection = Conn, paths = new[] { "b.txt" }, message = "with traps around" });
            Assert.Equal(0, commit.GetProperty("exitCode").GetInt32());
            await Ok(b, "git_branch", new { connection = Conn, name = "feature/after" });
            await Ok(b, "git_switch", new { connection = Conn, name = "feature/x" });
            var push = await Ok(b, "git_push", new { connection = Conn, remote = "origin", branch = "feature/x" });
            Assert.Equal(0, push.GetProperty("exitCode").GetInt32());
            await Ok(b, "git_fetch", new { connection = Conn, remote = "origin" });
            await Ok(b, "git_pull", new { connection = Conn, remote = "origin", branch = "feature/x" });
        }
        finally { foreach (var (name, value) in saved) Environment.SetEnvironmentVariable(name, value); }
        Assert.False(File.Exists(Marker), File.Exists(Marker) ? "something ran: " + File.ReadAllText(Marker) : "");
        Assert.Equal("with traps around", Git(Repo, "log", "-1", "--format=%s", "feature/x"));
    }

    [Fact]
    public async Task Output_is_cut_at_the_limit_and_the_result_says_so()
    {
        File.WriteAllText(Path.Combine(Repo, "big.txt"), string.Join("\n", Enumerable.Range(0, 5000).Select(i => "line number " + i)));
        Git(Repo, "add", "big.txt");
        await using var b = await ArrangeAsync(maxOutput: 2048);
        var diff = await Ok(b, "git_diff", new { connection = Conn, staged = true });
        Assert.True(diff.GetProperty("truncated").GetBoolean());
        Assert.True(diff.GetProperty("stdout").GetString()!.Length <= 2048);
    }

    // ---------------------------------------------------------------- configuration

    [Fact]
    public async Task Bad_repositories_remotes_and_rules_are_rejected_with_field_names()
    {
        var notRepo = Path.Combine(_work, "plain");
        Directory.CreateDirectory(notRepo);
        var gitFile = Path.Combine(_work, "gitfile");
        Directory.CreateDirectory(gitFile);
        File.WriteAllText(Path.Combine(gitFile, ".git"), "gitdir: " + Repo + "/.git\n");
        await using var b = new TestBroker();
        async Task<IpcResponse> Create(object config) => await b.AdminCallAsync("admin.connections.create", new { id = "bad", type = "git", name = "Bad", config });
        object Remote_(string url) => new { path = Repo, remotes = new[] { new { name = "origin", url } } };
        foreach (var config in new object[]
        {
            new { path = "relative/repo" }, new { path = Path.Combine(_work, "missing") }, new { path = notRepo }, new { path = gitFile },
            Remote_("ssh://git@example.test/x.git"), Remote_("git@example.test:x/y.git"), Remote_("ext::sh -c touch evil"), Remote_("http://example.test/x.git"), Remote_("https://user:secret@example.test/x.git"),
            Remote_("https://user@example.test/x.git"), Remote_("-oProxyCommand=x"), Remote_("relative/path"), Remote_("file://example.test/share/x.git"), Remote_("fd::3"), Remote_(""),
            new { path = Repo, remotes = new[] { new { name = "Origin", url = Remote } } }, new { path = Repo, remotes = new[] { new { name = "o", url = Remote }, new { name = "o", url = Remote } } },
            new { path = Repo, allowBranches = new[] { "../x" } }, new { path = Repo, denyBranches = new[] { "/abs" } }, new { path = Repo, authorEmail = "not an email" }, new { path = Repo, authorName = "A <b>" },
            new { path = Repo, timeoutSeconds = 0 }, new { path = Repo, maxOutputBytes = 10 }, new { path = Repo, surprise = true },
        })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Create(config)).Error?.Code);
        Assert.True((await Create(new { path = Repo, remotes = new[] { new { name = "origin", url = Remote }, new { name = "mirror", url = "file:///" + Fwd(Remote) }, new { name = "web", url = "https://example.test/x.git" } } })).Ok);
        // A repository inside the broker's own folder is refused when used.
    }

    [Fact]
    public void Remembering_a_branch_allows_exactly_that_branch_and_never_a_denied_one_or_a_force_push()
    {
        var c = new GitConnector();
        var config = c.NormalizeConfig(JsonSerializer.SerializeToElement(new { path = Repo, remotes = new[] { new { name = "origin", url = Remote } }, allowBranches = new[] { "feature/**" }, denyBranches = new[] { "main" } }));
        var remembered = c.Remember(config, "push", JsonSerializer.SerializeToElement(new { remote = "origin", branch = "topic/y" }));
        Assert.Equal(["feature/**", "topic/y"], remembered.GetProperty("allowBranches").EnumerateArray().Select(e => e.GetString()));
        Assert.Throws<ToolException>(() => c.Remember(config, "push", JsonSerializer.SerializeToElement(new { remote = "origin", branch = "main" })));
        Assert.Throws<ToolException>(() => c.Remember(config, "push_force", JsonSerializer.SerializeToElement(new { remote = "origin", branch = "topic/y" })));
        Assert.Throws<ToolException>(() => c.Remember(config, "status", JsonSerializer.SerializeToElement(new { })));
        Assert.Throws<ToolException>(() => c.Remember(config, "push", JsonSerializer.SerializeToElement(new { remote = "origin", branch = "--force" })));
    }
}
