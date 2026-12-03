using System.Net;
using System.Text;
using System.Text.Json;
using PirateBrig.Core;

namespace PirateBrig.UnitTests;

public class PolicyEvaluatorTests
{
    private static readonly Principal Agent = new("agent", "windows-sid", "S-1-5-21-1", "active", 0);
    private static readonly ResourceFacts Host = new("host-1", ["docker", "lab"]);

    private static PolicyRule Rule(string effect, string action, string res = "*", string child = "*", bool enabled = true, string principal = "agent") =>
        new(Guid.NewGuid().ToString("N"), principal, effect, action, res, child, enabled);

    [Fact]
    public void No_rules_means_deny() =>
        Assert.False(PolicyEvaluator.Evaluate(Agent, [], Permissions.InventoryRead, Host).Allowed);

    [Fact]
    public void Matching_allow_permits() =>
        Assert.True(PolicyEvaluator.Evaluate(Agent, [Rule("allow", Permissions.InventoryRead, "id:host-1")], Permissions.InventoryRead, Host).Allowed);

    [Fact]
    public void Explicit_deny_wins_over_allow_regardless_of_order()
    {
        var allow = Rule("allow", Permissions.HealthRead);
        var deny = Rule("deny", Permissions.HealthRead, "id:host-1");
        Assert.False(PolicyEvaluator.Evaluate(Agent, [allow, deny], Permissions.HealthRead, Host).Allowed);
        Assert.False(PolicyEvaluator.Evaluate(Agent, [deny, allow], Permissions.HealthRead, Host).Allowed);
        Assert.Equal("explicit_deny", PolicyEvaluator.Evaluate(Agent, [allow, deny], Permissions.HealthRead, Host).Reason);
    }

    [Fact]
    public void Wildcard_deny_blocks_every_action() =>
        Assert.False(PolicyEvaluator.Evaluate(Agent, [Rule("allow", Permissions.MetricsRead), Rule("deny", "*", "tag:lab")], Permissions.MetricsRead, Host).Allowed);

    [Theory]
    [InlineData("id:other", false)]
    [InlineData("tag:docker", true)]
    [InlineData("tag:prod", false)]
    [InlineData("*", true)]
    public void Resource_selectors(string selector, bool expected) =>
        Assert.Equal(expected, PolicyEvaluator.Evaluate(Agent, [Rule("allow", Permissions.HealthRead, selector)], Permissions.HealthRead, Host).Allowed);

    [Fact]
    public void A_grant_on_one_action_does_not_grant_another() =>
        Assert.False(PolicyEvaluator.Evaluate(Agent, [Rule("allow", Permissions.HealthRead)], Permissions.LogsRead, Host).Allowed);

    [Fact]
    public void Child_specific_allow_does_not_grant_other_children_or_the_parent()
    {
        var rules = new[] { Rule("allow", Permissions.WorkloadRead, "*", "name:web") };
        Assert.True(PolicyEvaluator.Evaluate(Agent, rules, Permissions.WorkloadRead, Host, new ChildFacts("w_1", "web")).Allowed);
        Assert.False(PolicyEvaluator.Evaluate(Agent, rules, Permissions.WorkloadRead, Host, new ChildFacts("w_2", "db")).Allowed);
        Assert.False(PolicyEvaluator.Evaluate(Agent, rules, Permissions.WorkloadRead, Host).Allowed);
    }

    [Fact]
    public void A_child_scoped_grant_admits_the_caller_to_child_level_tools_only()
    {
        var scoped = new[] { Rule("allow", Permissions.WorkloadRead, "id:host-1", "name:web") };
        Assert.True(PolicyEvaluator.AllowedForSomeChild(Agent, scoped, Permissions.WorkloadRead, Host));
        Assert.False(PolicyEvaluator.Evaluate(Agent, scoped, Permissions.WorkloadRead, Host).Allowed);            // still not the whole host
        Assert.False(PolicyEvaluator.AllowedForSomeChild(Agent, scoped, Permissions.LogsRead, Host));             // nor another action
        Assert.False(PolicyEvaluator.AllowedForSomeChild(Agent, scoped, Permissions.WorkloadRead, new ResourceFacts("other", [])));
        Assert.False(PolicyEvaluator.AllowedForSomeChild(Agent, [.. scoped, Rule("deny", Permissions.WorkloadRead, "id:host-1")], Permissions.WorkloadRead, Host));
        Assert.False(PolicyEvaluator.AllowedForSomeChild(Agent with { Status = "disabled" }, scoped, Permissions.WorkloadRead, Host));
    }

    [Fact]
    public void Child_deny_overrides_parent_wide_allow()
    {
        var rules = new[] { Rule("allow", Permissions.WorkloadRead), Rule("deny", Permissions.WorkloadRead, "*", "id:w_2") };
        Assert.True(PolicyEvaluator.Evaluate(Agent, rules, Permissions.WorkloadRead, Host, new ChildFacts("w_1", "web")).Allowed);
        Assert.False(PolicyEvaluator.Evaluate(Agent, rules, Permissions.WorkloadRead, Host, new ChildFacts("w_2", "db")).Allowed);
    }

    [Fact]
    public void Disabled_or_missing_principal_is_denied_even_with_allow_rules()
    {
        var rules = new[] { Rule("allow", Permissions.InventoryRead) };
        Assert.False(PolicyEvaluator.Evaluate(Agent with { Status = "disabled" }, rules, Permissions.InventoryRead, Host).Allowed);
        Assert.False(PolicyEvaluator.Evaluate(null, rules, Permissions.InventoryRead, Host).Allowed);
    }

    [Fact]
    public void Rules_for_another_principal_and_disabled_rules_do_not_apply()
    {
        Assert.False(PolicyEvaluator.Evaluate(Agent, [Rule("allow", Permissions.InventoryRead, principal: "someone-else")], Permissions.InventoryRead, Host).Allowed);
        Assert.False(PolicyEvaluator.Evaluate(Agent, [Rule("allow", Permissions.InventoryRead, enabled: false)], Permissions.InventoryRead, Host).Allowed);
    }

    [Fact]
    public void Unknown_action_names_are_never_allowed() =>
        Assert.False(PolicyEvaluator.Evaluate(Agent, [Rule("allow", "shell.exec")], "shell.exec", Host).Allowed);

    [Fact]
    public void Resource_scoped_rule_does_not_match_a_resourceless_request() =>
        Assert.False(PolicyEvaluator.Evaluate(Agent, [Rule("allow", Permissions.AuditRead, "id:host-1")], Permissions.AuditRead, null).Allowed);

    [Theory]
    [InlineData("allow", "*", "*", "*", "action")]
    [InlineData("allow", "shell.exec", "*", "*", "action")]
    [InlineData("permit", "inventory.read", "*", "*", "effect")]
    [InlineData("allow", "inventory.read", "name:x", "*", "resourceSelector")]
    [InlineData("allow", "inventory.read", "id:../x", "*", "resourceSelector")]
    [InlineData("allow", "inventory.read", "*", "tag:x", "childSelector")]
    public void Invalid_rules_are_rejected(string effect, string action, string res, string child, string field) =>
        Assert.Equal(field, PolicyEvaluator.ValidateRule(new PolicyRule("r1", "agent", effect, action, res, child, true)));

    [Fact]
    public void Wildcard_action_is_valid_only_for_deny() =>
        Assert.Null(PolicyEvaluator.ValidateRule(new PolicyRule("r1", "agent", "deny", "*", "*", "*", true)));

    [Fact]
    public void Observer_bundle_contains_no_mutating_or_log_permission()
    {
        Assert.Empty(PirateBrig.Broker.Admin.RoleBundles.Observer.Intersect(Permissions.Mutating));
        Assert.DoesNotContain(Permissions.LogsRead, PirateBrig.Broker.Admin.RoleBundles.Observer);
        Assert.DoesNotContain(Permissions.CredentialUseTest, PirateBrig.Broker.Admin.RoleBundles.Observer);
    }
}

public class StrictJsonTests
{
    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement.Clone();

    [Fact]
    public void Unknown_properties_are_rejected() =>
        Assert.Throws<ToolException>(() => StrictJson.Read<ResourceGetRequest>(Parse("""{"resourceId":"a","approved":true}""")));

    [Fact]
    public void Missing_required_property_is_rejected() =>
        Assert.Throws<ToolException>(() => StrictJson.Read<ResourceGetRequest>(Parse("{}")));

    [Fact]
    public void Null_for_a_required_value_is_rejected() =>
        Assert.Throws<ToolException>(() => StrictJson.Read<ResourceGetRequest>(Parse("""{"resourceId":null}""")));

    [Fact]
    public void Numbers_supplied_as_strings_are_rejected() =>
        Assert.Throws<ToolException>(() => StrictJson.Read<InventoryListRequest>(Parse("""{"limit":"5"}""")));

    [Fact]
    public void Property_names_are_case_sensitive() =>
        Assert.Throws<ToolException>(() => StrictJson.Read<ResourceGetRequest>(Parse("""{"ResourceId":"a"}""")));

    [Fact]
    public void Duplicate_keys_are_rejected_when_parsing() =>
        Assert.ThrowsAny<JsonException>(() => StrictJson.ParseDocument(Encoding.UTF8.GetBytes("""{"a":1,"a":2}""")));

    [Fact]
    public void Deep_nesting_is_rejected_when_parsing()
    {
        var deep = string.Concat(Enumerable.Repeat("[", 40)) + string.Concat(Enumerable.Repeat("]", 40));
        Assert.ThrowsAny<JsonException>(() => StrictJson.ParseDocument(Encoding.UTF8.GetBytes(deep)));
    }

    [Theory]
    [InlineData("{\"a\":\"line\\nbreak\"}")]
    [InlineData("{\"a\":\"nul\\u0000\"}")]
    [InlineData("{\"a\":\"esc\\u001b[31m\"}")]
    public void Control_characters_are_rejected(string json) =>
        Assert.Throws<ToolException>(() => StrictJson.Guard(Parse(json)));

    [Fact]
    public void Oversized_strings_arrays_and_objects_are_rejected()
    {
        Assert.Throws<ToolException>(() => StrictJson.Guard(Parse("{\"a\":\"" + new string('x', 3000) + "\"}")));
        Assert.Throws<ToolException>(() => StrictJson.Guard(Parse("[" + string.Join(",", Enumerable.Repeat("1", 101)) + "]")));
        Assert.Throws<ToolException>(() => StrictJson.Guard(Parse("{" + string.Join(",", Enumerable.Range(0, 40).Select(i => $"\"k{i}\":1")) + "}")));
    }

    [Fact]
    public void Ordinary_input_passes() => StrictJson.Guard(Parse("""{"resourceId":"lab-1","sections":["summary"],"limit":5}"""));
}

public class CheckTests
{
    [Theory]
    [InlineData("lab-linux-01")]
    [InlineData("w_0123456789abcdef")]
    [InlineData("a")]
    public void Valid_ids(string id) => Assert.Equal(id, Check.Id(id, "id"));

    [Theory]
    [InlineData("")]
    [InlineData("-rf")]
    [InlineData("--help")]
    [InlineData("../etc/passwd")]
    [InlineData("a;rm -rf /")]
    [InlineData("a b")]
    [InlineData("$(id)")]
    [InlineData("`id`")]
    [InlineData("a|b")]
    [InlineData("UPPER")]
    [InlineData("a\\b")]
    [InlineData("a/b")]
    [InlineData("аdmin")] // Cyrillic a
    [InlineData("a%00")]
    public void Ids_that_could_become_options_paths_or_commands_are_rejected(string id) =>
        Assert.Throws<ToolException>(() => Check.Id(id, "id"));

    [Fact]
    public void Id_longer_than_128_is_rejected() => Assert.Throws<ToolException>(() => Check.Id(new string('a', 129), "id"));

    [Theory]
    [InlineData("2026-11-25T10:00:00Z", true)]
    [InlineData("2026-11-25T10:00:00.123Z", true)]
    [InlineData("2026-11-25T10:00:00+00:00", true)]
    [InlineData("2026-11-25T10:00:00-05:00", false)]
    [InlineData("2026-11-25 10:00:00", false)]
    [InlineData("yesterday", false)]
    [InlineData("2026-13-45T10:00:00Z", false)]
    public void Timestamps_must_be_rfc3339_utc(string value, bool ok)
    {
        if (ok) Check.Timestamp(value, "since");
        else Assert.Throws<ToolException>(() => Check.Timestamp(value, "since"));
    }

    [Fact]
    public void Time_range_bounds()
    {
        var now = new DateTimeOffset(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);
        Check.TimeRange("2026-11-25T00:00:00Z", null, now, TimeSpan.FromHours(24));
        Assert.Throws<ToolException>(() => Check.TimeRange("2026-11-25T11:00:00Z", "2026-11-25T10:00:00Z", now, TimeSpan.FromHours(24)));
        Assert.Throws<ToolException>(() => Check.TimeRange("2026-11-20T00:00:00Z", null, now, TimeSpan.FromHours(24)));
    }

    [Fact]
    public void Range_and_enum_checks()
    {
        Assert.Equal(25, Check.Range(null, "limit", 1, 100, 25));
        Assert.Throws<ToolException>(() => Check.Range(0, "limit", 1, 100, 25));
        Assert.Throws<ToolException>(() => Check.Range(1000, "limit", 1, 100, 25));
        Assert.Throws<ToolException>(() => Check.OneOf("LINUX", "kind", Vocab.ResourceKinds));
        Assert.Throws<ToolException>(() => Check.DistinctSet(["cpu_percent", "cpu_percent"], "metrics", Vocab.Metrics, 1, 8));
    }

    [Fact]
    public void Error_messages_never_echo_the_rejected_value()
    {
        var e = Assert.Throws<ToolException>(() => Check.Id("../../secret-value", "resourceId"));
        Assert.DoesNotContain("secret-value", e.Message);
        Assert.Equal(ErrorCodes.InvalidArgument, e.Code);
    }
}

public class ErrorTests
{
    [Fact]
    public void Unknown_codes_collapse_to_internal_error_and_unsafe_field_names_are_dropped()
    {
        var e = new ToolException("made_up; DROP TABLE", "field with spaces and 'quotes'");
        Assert.Equal(ErrorCodes.InternalError, e.Code);
        Assert.Null(e.Field);
        Assert.DoesNotContain("DROP", e.Message);
        Assert.DoesNotContain("quotes", e.Message);
    }

    [Fact]
    public void Every_code_has_a_fixed_message() =>
        Assert.All(ErrorCodes.All, c => Assert.False(string.IsNullOrWhiteSpace(ErrorCodes.SafeMessage(c))));

    [Fact]
    public void Mutation_related_codes_are_not_marked_retryable()
    {
        foreach (var c in new[] { ErrorCodes.StateDrift, ErrorCodes.ApprovalExpired, ErrorCodes.ApprovalRevoked, ErrorCodes.InternalError, ErrorCodes.Unauthorized, ErrorCodes.TrustFailure, ErrorCodes.InvalidArgument })
            Assert.False(ErrorCodes.IsRetryable(c));
    }
}

public class InventoryValidatorTests
{
    private static readonly HashSet<string> Providers = ["fixture", "ssh"];
    private static readonly HashSet<string> Creds = ["cred-a"];

    private static InventoryDocument Doc(ImportEndpoint endpoint, IReadOnlyList<ImportService>? services = null, IReadOnlyList<ImportBinding>? bindings = null) => new(1,
        [new ImportResource("host-1", "Host 1", "linux", Endpoints: [endpoint], Services: services, CredentialBindings: bindings)],
        [new ImportTrustProfile("pin-1", "ssh-host-key", ["SHA256:" + new string('A', 43)])]);

    private static ImportEndpoint Ep(string address = "192.0.2.10", string host = "host.example.invalid", string? trust = "pin-1", string protocol = "ssh", string provider = "fixture", int port = 22) =>
        new("ep-1", protocol, host, [address], port, provider, trust);

    [Fact]
    public void Valid_document_has_no_errors() => Assert.Empty(InventoryValidator.Validate(Doc(Ep()), Creds, Providers));

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("169.254.169.254")]
    [InlineData("169.254.10.10")]
    [InlineData("0.0.0.0")]
    [InlineData("224.0.0.1")]
    [InlineData("fe80::1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("not-an-ip")]
    [InlineData("192.0.2.0/24")]
    public void Loopback_link_local_metadata_and_non_addresses_are_rejected(string address) =>
        Assert.NotEmpty(InventoryValidator.Validate(Doc(Ep(address)), Creds, Providers));

    [Theory]
    [InlineData("host;rm")]
    [InlineData("-oProxyCommand=x")]
    [InlineData("user@host")]
    [InlineData("host name")]
    [InlineData("HOST")]
    public void Hostnames_that_are_not_plain_dns_names_are_rejected(string host) =>
        Assert.NotEmpty(InventoryValidator.Validate(Doc(Ep(host: host)), Creds, Providers));

    [Fact]
    public void Ssh_and_https_endpoints_require_a_trust_profile() =>
        Assert.Contains(InventoryValidator.Validate(Doc(Ep(trust: null)), Creds, Providers), e => e.Contains("trustProfileId"));

    [Fact]
    public void Unresolved_trust_provider_and_credential_references_are_rejected()
    {
        Assert.NotEmpty(InventoryValidator.Validate(Doc(Ep(trust: "missing")), Creds, Providers));
        Assert.NotEmpty(InventoryValidator.Validate(Doc(Ep(provider: "runtime-plugin")), Creds, Providers));
        Assert.NotEmpty(InventoryValidator.Validate(Doc(Ep(), bindings: [new ImportBinding("ep-1", "observe", "cred-missing")]), Creds, Providers));
        Assert.Empty(InventoryValidator.Validate(Doc(Ep(), bindings: [new ImportBinding("ep-1", "observe", "cred-a")]), Creds, Providers));
    }

    [Theory]
    [InlineData("-rf.service")]
    [InlineData("nginx.service; reboot")]
    [InlineData("$(reboot)")]
    [InlineData("a b")]
    [InlineData("../x")]
    [InlineData("")]
    public void Unit_names_that_could_inject_options_or_commands_are_rejected(string unit) =>
        Assert.NotEmpty(InventoryValidator.Validate(Doc(Ep(), services: [new ImportService("s1", "web", unit)]), Creds, Providers));

    [Fact]
    public void Weak_or_malformed_host_key_pins_are_rejected()
    {
        var doc = new InventoryDocument(1, [], [new ImportTrustProfile("pin-1", "ssh-host-key", ["MD5:aa:bb"])]);
        Assert.NotEmpty(InventoryValidator.Validate(doc, Creds, Providers));
        Assert.NotEmpty(InventoryValidator.Validate(new InventoryDocument(1, [], [new ImportTrustProfile("pin-1", "ssh-host-key", [])]), Creds, Providers));
    }

    [Fact]
    public void Requires_cycles_and_dangling_dependencies_are_rejected()
    {
        var doc = new InventoryDocument(1,
            [new ImportResource("a", "A", "linux"), new ImportResource("b", "B", "linux")], null,
            [new Dependency("a", "b", "requires"), new Dependency("b", "a", "requires")]);
        Assert.Contains(InventoryValidator.Validate(doc, Creds, Providers), e => e.Contains("cycle"));
        var dangling = new InventoryDocument(1, [new ImportResource("a", "A", "linux")], null, [new Dependency("a", "zzz", "requires")]);
        Assert.NotEmpty(InventoryValidator.Validate(dangling, Creds, Providers));
    }

    [Fact]
    public void Connect_time_address_check_accepts_only_approved_addresses()
    {
        Assert.True(AddressPolicy.IsApproved(IPAddress.Parse("192.0.2.10"), ["192.0.2.10"]));
        Assert.True(AddressPolicy.IsApproved(IPAddress.Parse("::ffff:192.0.2.10"), ["192.0.2.10"]));
        Assert.False(AddressPolicy.IsApproved(IPAddress.Parse("192.0.2.11"), ["192.0.2.10"]));
        Assert.False(AddressPolicy.IsApproved(IPAddress.Parse("127.0.0.1"), ["127.0.0.1"]));
        Assert.False(AddressPolicy.IsApproved(IPAddress.Parse("169.254.169.254"), ["169.254.169.254"]));
    }
}

public class RedactorTests
{
    private const string Secret = "S3cr3t-Canary-Value!9";

    [Fact]
    public void Known_secret_and_its_encodings_are_removed()
    {
        var r = new Redactor();
        r.RegisterSecret(Secret);
        var bytes = Encoding.UTF8.GetBytes(Secret);
        foreach (var variant in new[] { Secret, Convert.ToBase64String(bytes), Uri.EscapeDataString(Secret), Convert.ToHexString(bytes), Convert.ToHexStringLower(bytes) })
        {
            var (text, count) = r.Redact($"prefix {variant} suffix");
            Assert.DoesNotContain(variant, text);
            Assert.True(count >= 1);
            Assert.StartsWith("prefix ", text);
        }
    }

    [Theory]
    [InlineData("Authorization: Bearer abcdefghijklmnop123456", "abcdefghijklmnop123456")]
    [InlineData("Cookie: session=abc123def456; other=1", "abc123def456")]
    [InlineData("Set-Cookie: sid=zzzzzzzzzzzz; HttpOnly", "zzzzzzzzzzzz")]
    [InlineData("X-API-Key: k-1234567890", "k-1234567890")]
    [InlineData("connecting with password=hunter2hunter2 to db", "hunter2hunter2")]
    [InlineData("config: {\"api_key\": \"qwertyuiop123\"}", "qwertyuiop123")]
    [InlineData("TOKEN='abc.def.ghi-123'", "abc.def.ghi-123")]
    [InlineData("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U seen", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")]
    [InlineData("clone https://deploy:ghs_pat_value_1234@git.example.invalid/repo.git", "ghs_pat_value_1234")]
    [InlineData("key AKIAABCDEFGHIJKLMNOP leaked", "AKIAABCDEFGHIJKLMNOP")]
    public void Common_credential_shapes_are_removed(string input, string mustNotAppear)
    {
        var (text, count) = new Redactor().Redact(input);
        Assert.DoesNotContain(mustNotAppear, text);
        Assert.True(count >= 1);
    }

    [Fact]
    public void Private_key_blocks_are_removed_even_when_truncated()
    {
        var pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\nAAAAB3NzaC1yc2EAAAADAQABAAABAQC7\n-----END OPENSSH PRIVATE KEY-----";
        Assert.DoesNotContain("b3BlbnNzaC1rZXk", new Redactor().Redact("key:\n" + pem + "\nend").Text);
        Assert.DoesNotContain("b3BlbnNzaC1rZXk", new Redactor().Redact("key:\n" + pem[..90]).Text);
    }

    [Fact]
    public void Each_line_of_a_registered_multiline_secret_is_removed_on_its_own()
    {
        var r = new Redactor();
        r.RegisterSecret("-----BEGIN OPENSSH PRIVATE KEY-----\nLINEONEOFTHEKEYMATERIAL00\nLINETWOOFTHEKEYMATERIAL11\n-----END OPENSSH PRIVATE KEY-----");
        Assert.DoesNotContain("LINETWOOFTHEKEYMATERIAL11", r.Redact("stray fragment LINETWOOFTHEKEYMATERIAL11 in a log").Text);
    }

    [Fact]
    public void Ordinary_text_is_preserved()
    {
        var (text, count) = new Redactor().Redact("nginx: upstream timed out (110: Connection timed out) while reading response header");
        Assert.Equal(0, count);
        Assert.Contains("upstream timed out", text);
    }

    [Fact]
    public void Sanitizer_strips_control_and_bidi_characters_and_truncates()
    {
        var cleaned = TextSanitizer.Clean("a\u001b[31mred‮evil\r\nnext" + new string('x', 100), 20);
        Assert.Equal(20, cleaned.Length);
        Assert.DoesNotContain('\u001b', cleaned);
        Assert.DoesNotContain('‮', cleaned);
        Assert.DoesNotContain('\n', cleaned);
    }
}

public class CursorTests
{
    private static readonly byte[] Key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public void Round_trip_and_binding()
    {
        var clock = new Clock(DateTimeOffset.UnixEpoch.AddYears(56));
        var codec = new CursorCodec(Key, clock);
        var c = codec.Encode("agent", "inventory_list", "f1", 25, 7);
        Assert.Equal((25, 7), codec.Decode(c, "agent", "inventory_list", "f1"));
        Assert.Throws<ToolException>(() => codec.Decode(c, "other-agent", "inventory_list", "f1"));
        Assert.Throws<ToolException>(() => codec.Decode(c, "agent", "audit_list", "f1"));
        Assert.Throws<ToolException>(() => codec.Decode(c, "agent", "inventory_list", "f2"));
    }

    [Fact]
    public void Tampered_forged_and_expired_cursors_are_rejected()
    {
        var clock = new Clock(DateTimeOffset.UnixEpoch.AddYears(56));
        var codec = new CursorCodec(Key, clock);
        var c = codec.Encode("agent", "t", "f", 0, 0);
        var flipped = (c[0] == 'A' ? 'B' : 'A') + c[1..];
        Assert.Throws<ToolException>(() => codec.Decode(flipped, "agent", "t", "f"));
        Assert.Throws<ToolException>(() => new CursorCodec(new byte[32], clock).Decode(c, "agent", "t", "f"));
        foreach (var junk in new[] { "", ".", "c_25", "../etc", "AAAA.BBBB", new string('A', 3000) })
            Assert.Throws<ToolException>(() => codec.Decode(junk, "agent", "t", "f"));
        clock.Now = clock.Now.AddMinutes(16);
        Assert.Throws<ToolException>(() => codec.Decode(c, "agent", "t", "f"));
    }
}

public class ToolCatalogTests
{
    private static IEnumerable<JsonElement> Objects(JsonElement schema)
    {
        if (schema.ValueKind != JsonValueKind.Object) yield break;
        if (schema.TryGetProperty("type", out var t) && t.GetString() == "object") yield return schema;
        if (schema.TryGetProperty("properties", out var props))
            foreach (var p in props.EnumerateObject())
                foreach (var o in Objects(p.Value)) yield return o;
        if (schema.TryGetProperty("items", out var items))
            foreach (var o in Objects(items)) yield return o;
    }

    [Fact]
    public void Every_object_schema_is_closed()
    {
        foreach (var tool in ToolCatalog.All)
            foreach (var obj in Objects(tool.InputSchema))
                Assert.True(obj.TryGetProperty("additionalProperties", out var ap) && ap.ValueKind == JsonValueKind.False, tool.Name);
    }

    [Fact]
    public void No_tool_accepts_hosts_urls_commands_paths_credentials_or_approval_inputs()
    {
        string[] forbidden = ["url", "uri", "host", "hostname", "address", "ip", "port", "cidr", "command", "cmd", "shell", "script", "args", "path", "file", "body", "headers",
            "password", "secret", "token", "credential", "credentialref", "key", "approved", "approval", "approver", "risk", "steps", "sql", "regex", "query", "yaml", "env"];
        foreach (var tool in ToolCatalog.All)
            foreach (var obj in Objects(tool.InputSchema))
                foreach (var p in obj.GetProperty("properties").EnumerateObject())
                {
                    // The DHCP reservation action takes the reserved address and hostname as typed, validated data. They are
                    // never a management endpoint: the appliance to contact always comes from inventory.
                    if (tool.Name == "plan_create" && p.Name is "address" or "hostname") continue;
                    Assert.DoesNotContain(p.Name.ToLowerInvariant(), forbidden);
                }
    }

    [Fact]
    public void No_passthrough_credential_or_administrative_tools_exist()
    {
        // Matched per name token: "plan_execute" submits a persisted plan and is not an "exec" tool.
        string[] banned = ["shell", "exec", "run", "http", "fetch", "request", "credential", "credentials", "secret", "password", "approve", "approval", "policy", "edit", "import", "principal", "delete", "remove", "prune", "restart", "stop", "start", "reboot", "update"];
        foreach (var tool in ToolCatalog.All)
            Assert.DoesNotContain(tool.Name.Split('_'), token => banned.Contains(token, StringComparer.OrdinalIgnoreCase));
        Assert.Equal(ToolCatalog.All.Count, ToolCatalog.All.Select(t => t.Name).Distinct().Count());
    }

    [Fact]
    public void Mvp_catalog_is_exactly_the_twelve_documented_tools()
    {
        string[] expected = ["audit_list", "connectivity_check", "context_get", "health_get", "inventory_list", "logs_get", "metrics_get", "resource_get", "service_get", "services_list", "workload_get", "workloads_list"];
        Assert.Equal(expected, ToolCatalog.All.Where(t => t.Phase <= 2).Select(t => t.Name).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Tools_that_persist_state_are_not_annotated_read_only()
    {
        Assert.False(ToolCatalog.Find("plan_create")!.ReadOnly);
        Assert.False(ToolCatalog.Find("plan_execute")!.ReadOnly);
    }

    [Fact]
    public void Plan_execute_schema_has_only_plan_id_and_request_key()
    {
        var props = ToolCatalog.Find("plan_execute")!.InputSchema.GetProperty("properties").EnumerateObject().Select(p => p.Name).Order().ToArray();
        Assert.Equal(["planId", "requestKey"], props);
    }

    [Fact]
    public void Every_permission_used_by_the_catalog_is_a_known_permission() =>
        Assert.All(ToolCatalog.All, t => Assert.Contains(t.Permission, Permissions.All));
}

public class IpcFramingTests
{
    [Fact]
    public async Task Round_trip()
    {
        using var ms = new MemoryStream();
        await IpcFraming.WriteAsync(ms, new IpcRequest("r1", "ping", JsonDocument.Parse("{}").RootElement), CancellationToken.None);
        ms.Position = 0;
        var back = await IpcFraming.ReadAsync<IpcRequest>(ms, CancellationToken.None);
        Assert.Equal("ping", back!.Method);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(IpcFraming.MaxFrameBytes + 1)]
    [InlineData(int.MaxValue)]
    public async Task Out_of_bounds_lengths_are_rejected_before_allocation(int length)
    {
        using var ms = new MemoryStream(BitConverter.GetBytes(length));
        await Assert.ThrowsAsync<InvalidDataException>(() => IpcFraming.ReadFrameAsync(ms, CancellationToken.None));
    }

    [Fact]
    public async Task Truncated_frames_are_rejected_and_clean_eof_returns_null()
    {
        using var truncated = new MemoryStream([.. BitConverter.GetBytes(100), 1, 2, 3]);
        await Assert.ThrowsAsync<InvalidDataException>(() => IpcFraming.ReadFrameAsync(truncated, CancellationToken.None));
        using var empty = new MemoryStream();
        Assert.Null(await IpcFraming.ReadFrameAsync(empty, CancellationToken.None));
    }
}

public class LocalSettingsTests
{
    private static string Write(byte[] content)
    {
        var path = Path.Combine(Path.GetTempPath(), "piratebrig-tests", Guid.NewGuid().ToString("N") + ".json");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content);
        return path;
    }

    private static string Write(string json) => Write(System.Text.Encoding.UTF8.GetBytes(json));

    [Fact]
    public void A_missing_file_uses_defaults() =>
        Assert.Equal(new LocalSettings("default-pipe", null, 5), LocalSettings.Load(Path.Combine(Path.GetTempPath(), "piratebrig-tests", "absent-" + Guid.NewGuid().ToString("N")), "default-pipe"));

    [Fact]
    public void A_byte_order_mark_is_tolerated()
    {
        var bytes = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(System.Text.Encoding.UTF8.GetBytes("""{"pipeName":"piratebrig-dev-agent","expectedBrokerSid":"S-1-5-18","connectTimeoutSeconds":7}""")).ToArray();
        Assert.Equal(new LocalSettings("piratebrig-dev-agent", "S-1-5-18", 7), LocalSettings.Load(Write(bytes), "default-pipe"));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{"pipeName":"a b"}""")]
    [InlineData("""{"pipeName":"..\\\\pipe\\\\other"}""")]
    [InlineData("""{"pipeName":"ok","expectedBrokerSid":"Administrator"}""")]
    [InlineData("""{"pipename":"typo-in-key"}""")]
    [InlineData("""{"pipeName":"ok","password":"x"}""")]
    [InlineData("""{"pipeName":"ok","connectTimeoutSeconds":0}""")]
    public void A_malformed_file_stops_the_program_instead_of_falling_back_to_defaults(string json)
    {
        var e = Assert.Throws<LocalSettingsException>(() => LocalSettings.Load(Write(json), "default-pipe"));
        Assert.DoesNotContain("typo-in-key", e.Message);
    }
}