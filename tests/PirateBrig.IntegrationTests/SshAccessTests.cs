using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;

namespace PirateBrig.IntegrationTests;

/// <summary>The typed settings of an SSH connection (ADR 043): validation, normalisation, and the "requires review" verdict.</summary>
public class SshAccessTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private static readonly SshConnector Connector = new(new RecordingRunner());

    private static JsonElement Doc(string json) => JsonDocument.Parse(json).RootElement.Clone();

    /// <summary>A strict, key-authenticated connection with the given extra members, as the portal would send it.</summary>
    private static JsonElement Strict(string extra = "", string mode = "strict", string auth = "key", bool ack = false) => Doc(
        $$"""{"address":"192.0.2.50","username":"brig","fingerprint":"{{Fingerprint}}","authentication":"{{auth}}","mode":"{{mode}}","acknowledgeRisky":{{(ack ? "true" : "false")}}{{(extra.Length == 0 ? "" : "," + extra)}}}""");

    private static string EntryJson(string quotedPath) => "\"files\":{\"entries\":[{\"path\":" + quotedPath + ",\"read\":\"allow\"}]}";
    private static string DenyJson(string quotedPath) => "\"files\":{\"deny\":[" + quotedPath + "]}";

    private static string[] Errors(JsonElement config) => Assert.Throws<ConnectionConfigException>(() => Connector.NormalizeConfig(config)).Errors.ToArray();

    [Fact]
    public void A_connection_without_typed_settings_is_stored_exactly_as_it_always_was()
    {
        var normal = Connector.NormalizeConfig(Doc($$"""{"address":"192.0.2.50","username":"brig","fingerprint":"{{Fingerprint}}","allow":["ls"]}""")).GetRawText();
        Assert.Equal(
            $$"""{"address":"192.0.2.50","port":22,"username":"brig","fingerprint":"{{Fingerprint}}","authentication":"key","mode":"standard","allow":["ls"],"deny":[],"acknowledgeRisky":false,"timeoutSeconds":30,"maxOutputBytes":262144,"helper":"/usr/local/sbin/piratebrig-exec"}""",
            normal);
        // Settings that are off say nothing: they are not stored.
        var off = Connector.NormalizeConfig(Strict("""
            "resources":"off","systemd":{"read":"off","update":"off"},"docker":{"onlyContainers":false},"kubernetes":{},"files":{"general":{"read":"off"}},"programs":{"docker":"/usr/bin/docker"}
            """)).GetRawText();
        Assert.DoesNotContain("systemd", off);
        Assert.DoesNotContain("docker", off.Replace("/usr/bin/docker", ""));
        Assert.DoesNotContain("kubernetes", off);
        Assert.DoesNotContain("files", off);
        Assert.DoesNotContain("programs", off);
        Assert.DoesNotContain("resources", off);
    }

    [Fact]
    public void Typed_settings_are_stored_in_canonical_form_and_normalising_again_changes_nothing()
    {
        var first = Connector.NormalizeConfig(Strict("""
            "resources":"allow",
            "systemd":{"read":"allow","update":"review"},
            "docker":{"read":"allow","delete":"review","onlyContainers":true,"containers":["web","cache","web"]},
            "kubernetes":{"read":"allow","write":"review","onlyNamespaces":true,"namespaces":["apps","batch"]},
            "files":{"general":{"read":"review"},"entries":[{"path":"~/notes","read":"allow","create":"review"},{"path":"/srv/app","read":"allow"}],"deny":["~/notes/private"]},
            "programs":{"kubectl":"/opt/bin/kubectl"}
            """));
        var text = first.GetRawText();
        Assert.Contains("\"resources\":\"allow\"", text);
        Assert.Contains("\"containers\":[\"web\",\"cache\"]", text);
        Assert.Contains("\"namespaces\":[\"apps\",\"batch\"]", text);
        Assert.Contains("\"deny\":[\"~/notes/private\"]", text);
        Assert.Contains("\"kubectl\":\"/opt/bin/kubectl\"", text);
        Assert.Equal(text, Connector.NormalizeConfig(first).GetRawText());
    }

    [Fact]
    public void The_helper_needs_a_key_and_the_login_shell_needs_each_class_to_be_allowed_by_name()
    {
        // Strict mode is the helper, which is confined by a key: a password cannot use it, and "allow everything" counts as a typed setting.
        Assert.Contains(Errors(Strict("\"systemd\":{\"read\":\"review\"}", auth: "password")), e => e.StartsWith("authentication:", StringComparison.Ordinal));
        Assert.Contains(Errors(Strict("\"files\":{\"entries\":[{\"path\":\"~/a\",\"read\":\"allow\"}]}", auth: "password")), e => e.StartsWith("authentication:", StringComparison.Ordinal));
        Assert.Contains(Errors(Strict("\"allowEverything\":true", auth: "password", ack: true)), e => e.StartsWith("authentication:", StringComparison.Ordinal));
        // The login shell has no helper, so strict mode may not name it.
        Assert.Contains(Errors(Strict("\"viaShell\":[\"docker\"],\"docker\":{\"read\":\"allow\"}")), e => e.StartsWith("viaShell:", StringComparison.Ordinal));
        // Standard mode: every class that is switched on has to be allowed through the login shell, by name.
        Assert.Contains(Errors(Strict("\"resources\":\"allow\"", mode: "standard")), e => e.StartsWith("resources:", StringComparison.Ordinal));
        Assert.Contains(Errors(Strict("\"files\":{\"general\":{\"read\":\"allow\"}},\"viaShell\":[\"docker\"]", mode: "standard", auth: "password")), e => e.StartsWith("files:", StringComparison.Ordinal));
        var ok = Connector.NormalizeConfig(Strict("\"viaShell\":[\"systemd\",\"docker\"],\"docker\":{\"read\":\"allow\"},\"systemd\":{\"update\":\"review\"}", mode: "standard", auth: "password")).GetRawText();
        Assert.Contains("\"viaShell\":[\"systemd\",\"docker\"]", ok);
        // A listed class with nothing switched on says nothing, so the stored document is as small as it can be.
        Assert.DoesNotContain("viaShell", Connector.NormalizeConfig(Strict("\"viaShell\":[\"docker\"]", mode: "standard", auth: "password")).GetRawText());
        // With Allow everything the listed classes stay: they are what it reaches.
        Assert.Contains("\"viaShell\":[\"files\"]", Connector.NormalizeConfig(Strict("\"allowEverything\":true,\"viaShell\":[\"files\"]", mode: "standard", auth: "password", ack: true)).GetRawText());
        // Unknown and repeated names are refused.
        Assert.Contains(Errors(Strict("\"viaShell\":[\"sudo\"]", mode: "standard")), e => e.StartsWith("viaShell:", StringComparison.Ordinal));
        Assert.Contains(Errors(Strict("\"viaShell\":[\"docker\",\"docker\"]", mode: "standard")), e => e.StartsWith("viaShell:", StringComparison.Ordinal));
        // A connection with no typed settings is accepted in either mode, with either sign-in.
        Connector.NormalizeConfig(Strict(mode: "standard", auth: "password"));
        Connector.NormalizeConfig(Strict("\"systemd\":{\"read\":\"off\"}", mode: "standard", auth: "password"));
        Connector.NormalizeConfig(Strict(auth: "password"));
    }

    [Theory]
    [InlineData("\"resources\":\"yes\"", "resources:")]
    [InlineData("\"systemd\":{\"read\":\"ALLOW\"}", "systemd.read:")]
    [InlineData("\"docker\":{\"write\":true}", "")]
    [InlineData("\"docker\":{\"onlyContainers\":true}", "docker.containers:")]
    [InlineData("\"docker\":{\"onlyContainers\":true,\"containers\":[]}", "docker.containers:")]
    [InlineData("\"docker\":{\"containers\":[\"abc123\"]}", "docker.containers:")]
    [InlineData("\"docker\":{\"containers\":[\"-rf\"]}", "docker.containers:")]
    [InlineData("\"docker\":{\"containers\":[\"a b\"]}", "docker.containers:")]
    [InlineData("\"docker\":{\"containers\":[\"web/../x\"]}", "docker.containers:")]
    [InlineData("\"kubernetes\":{\"onlyNamespaces\":true}", "kubernetes.namespaces:")]
    [InlineData("\"kubernetes\":{\"namespaces\":[\"Apps\"]}", "kubernetes.namespaces:")]
    [InlineData("\"kubernetes\":{\"namespaces\":[\"-apps\"]}", "kubernetes.namespaces:")]
    [InlineData("\"kubernetes\":{\"namespaces\":[\"apps_1\"]}", "kubernetes.namespaces:")]
    [InlineData("\"systemd\":{\"delete\":\"allow\"}", "")]
    [InlineData("\"unknown\":1", "")]
    [InlineData("\"programs\":{\"docker\":\"docker\"}", "programs.docker:")]
    [InlineData("\"programs\":{\"sudo\":\"/usr/bin/../bin/sudo\"}", "programs.sudo:")]
    [InlineData("\"programs\":{\"kubectl\":\"/opt//kubectl\"}", "programs.kubectl:")]
    public void A_setting_that_is_not_valid_is_refused_with_its_field_named(string extra, string field)
    {
        var errors = Errors(Strict(extra));
        if (field.Length > 0) Assert.Contains(errors, e => e.StartsWith(field, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("")]
    [InlineData("relative/path")]
    [InlineData("~root/x")]
    [InlineData("~x")]
    [InlineData("/")]
    [InlineData("~/")]
    [InlineData("/srv/")]
    [InlineData("/srv/../etc")]
    [InlineData("/srv/./x")]
    [InlineData("~/a/..")]
    [InlineData("/srv//x")]
    [InlineData("/srv/a\\b")]
    [InlineData("/srv/$HOME")]
    [InlineData("/srv/*")]
    [InlineData("/srv/a?")]
    [InlineData("/srv/{a,b}")]
    [InlineData("/srv/[a]")]
    [InlineData("/srv/a;b")]
    [InlineData("/srv/`id`")]
    [InlineData("/srv/a\nb")]
    [InlineData("/srv/a\u0000b")]
    [InlineData("/srv/a\u007fb")]
    public void A_file_path_that_is_not_plain_names_is_refused_whether_it_is_an_entry_or_a_deny_path(string path)
    {
        var quoted = JsonSerializer.Serialize(path);
        Assert.Contains(Errors(Strict(EntryJson(quoted))), e => e.StartsWith("files.entries[0].path:", StringComparison.Ordinal));
        Assert.Contains(Errors(Strict(DenyJson(quoted))), e => e.StartsWith("files.deny:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("~")]
    [InlineData("~/notes")]
    [InlineData("~/.config/app")]
    [InlineData("/srv/app")]
    [InlineData("/var/log/app.log")]
    [InlineData("/home/user/my files/x y")]
    [InlineData("/srv/é")]
    public void A_plain_absolute_or_home_path_is_accepted(string path)
    {
        var quoted = JsonSerializer.Serialize(path);
        Connector.NormalizeConfig(Strict(EntryJson(quoted)));
    }

    [Fact]
    public void The_lists_are_limited_and_a_path_listed_twice_is_refused()
    {
        var many = string.Join(",", Enumerable.Range(0, 51).Select(i => $"\"/srv/d{i}\""));
        Assert.Contains(Errors(Strict("\"files\":{\"deny\":[" + many + "]}")), e => e.StartsWith("files.deny:", StringComparison.Ordinal));
        var entries = string.Join(",", Enumerable.Range(0, 51).Select(i => $"{{\"path\":\"/srv/d{i}\",\"read\":\"allow\"}}"));
        Assert.Contains(Errors(Strict("\"files\":{\"entries\":[" + entries + "]}")), e => e.StartsWith("files.entries:", StringComparison.Ordinal));
        Assert.Contains(Errors(Strict("\"files\":{\"entries\":[{\"path\":\"~/a\",\"read\":\"allow\"},{\"path\":\"~/a\",\"write\":\"review\"}]}")), e => e.Contains("listed twice", StringComparison.Ordinal));
        var containers = string.Join(",", Enumerable.Range(0, 101).Select(i => $"\"c{i}\""));
        Assert.Contains(Errors(Strict("\"docker\":{\"containers\":[" + containers + "]}")), e => e.StartsWith("docker.containers:", StringComparison.Ordinal));
        var spaces = string.Join(",", Enumerable.Range(0, 51).Select(i => $"\"n{i}\""));
        Assert.Contains(Errors(Strict("\"kubernetes\":{\"namespaces\":[" + spaces + "]}")), e => e.StartsWith("kubernetes.namespaces:", StringComparison.Ordinal));
    }

    [Fact]
    public void Allow_everything_must_be_acknowledged_and_changes_what_exec_is_judged_as()
    {
        Assert.Contains(Errors(Strict("\"allowEverything\":true")), e => e.StartsWith("allowEverything:", StringComparison.Ordinal));
        var config = Connector.NormalizeConfig(Strict("\"allowEverything\":true,\"deny\":[\"rm .*\"]", ack: true));
        Assert.Contains("\"allowEverything\":true", config.GetRawText());

        RuleCheck Judge(string operation, string args, bool rawShell = false) =>
            Connector.Check(operation, Doc(args), new ConnectorContext
            {
                Connection = new ConnectionRecord("box", "ssh", "Box", true, 1, true, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch),
                Config = config, Clock = TimeProvider.System, RawShell = rawShell, Options = new PirateBrig.Broker.BrokerOptions(),
            });

        Assert.Equal(RuleVerdict.Listed, Judge("exec", """{"argv":["/usr/bin/anything","at","all"]}""").Verdict);
        // Deny rules still win, and raw shell text still needs its own grant.
        Assert.Equal(RuleVerdict.Blocked, Judge("exec", """{"argv":["rm","-rf","x"]}""").Verdict);
        Assert.Equal(RuleVerdict.Blocked, Judge("exec", """{"shell":"ls | wc"}""").Verdict);
    }

    [Fact]
    public void Offered_says_exec_is_always_there_and_never_offers_a_name_it_does_not_know()
    {
        var config = Connector.NormalizeConfig(Strict());
        Assert.True(Connector.Offered("exec", config));
        Assert.False(Connector.Offered("docker_read", config));
        Assert.False(Connector.Offered("anything_else", config));
    }

    [Fact]
    public void Remembering_a_command_keeps_every_typed_setting_and_only_exec_can_be_remembered()
    {
        var config = Connector.NormalizeConfig(Strict("""
            "resources":"review","systemd":{"read":"allow"},"docker":{"onlyContainers":true,"containers":["web"],"update":"review"},
            "files":{"entries":[{"path":"~/n","read":"allow"}],"deny":["~/n/p"]},"allow":["uptime"]
            """));
        var remembered = Connector.Remember(config, "exec", Doc("""{"argv":["hostname"]}"""));
        var text = remembered.GetRawText();
        Assert.Contains("hostname", text);
        foreach (var kept in new[] { "\"resources\":\"review\"", "\"containers\":[\"web\"]", "\"path\":\"~/n\"", "\"deny\":[\"~/n/p\"]", "\"systemd\":{\"read\":\"allow\"}" }) Assert.Contains(kept, text);

        Assert.True(Connector.CanRemember("exec"));
        Assert.False(Connector.CanRemember("docker_update"));
        Assert.Throws<ToolException>(() => Connector.Remember(config, "docker_update", Doc("""{"argv":["hostname"]}""")));
        Assert.Throws<ToolException>(() => Connector.RememberPattern(config, "docker_update", Doc("""{"argv":["systemctl","status","x"]}"""), Doc("""["exact","exact","name"]""")));
    }

    private static Grant GrantOf(string mode, bool allowAll = false) =>
        new("g", "agent", "box", "*", mode, allowAll, false, DateTimeOffset.UnixEpoch, null, DateTimeOffset.UnixEpoch, "", null);

    [Theory]
    [InlineData("allow", false)]
    [InlineData("allow", true)]
    [InlineData("ask", false)]
    public void A_review_verdict_always_asks_whatever_the_grant_says(string mode, bool allowAll)
    {
        var decision = GrantEngine.Decide([GrantOf(mode, allowAll)], "x", (_, _) => RuleCheck.Review("do it"));
        Assert.Equal(DecisionKind.Ask, decision.Kind);
        Assert.Equal(RuleVerdict.Review, decision.Check!.Verdict);
    }

    [Fact]
    public void A_review_verdict_is_still_refused_by_a_deny_grant_and_does_not_hide_a_block()
    {
        Assert.Equal(DecisionKind.Deny, GrantEngine.Decide([GrantOf("allow"), GrantOf("deny")], "x", (_, _) => RuleCheck.Review("do it")).Kind);
        Assert.Equal(DecisionKind.NoGrant, GrantEngine.Decide([], "x", (_, _) => RuleCheck.Review("do it")).Kind);
        Assert.Equal(DecisionKind.Deny, GrantEngine.Decide([GrantOf("allow", true)], "x", (_, _) => RuleCheck.Blocked("no", "rule")).Kind);
        // The verdicts that existed before behave as they did.
        Assert.Equal(DecisionKind.Allow, GrantEngine.Decide([GrantOf("allow")], "x", (_, _) => RuleCheck.Listed("ok")).Kind);
        Assert.Equal(DecisionKind.Allow, GrantEngine.Decide([GrantOf("allow", true)], "x", (_, _) => RuleCheck.Unlisted("ok", "r")).Kind);
        Assert.Equal(DecisionKind.Ask, GrantEngine.Decide([GrantOf("allow")], "x", (_, _) => RuleCheck.Unlisted("ok", "r")).Kind);
    }
}
