using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>Google sign-in with the administrator's own OAuth client, and the Gmail and Drive connections (ADR 029), against a local fake of Google.</summary>
public class GoogleConnectorTests
{
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Conn = "g";
    private const string Redirect = "http://127.0.0.1:5174/oauth/callback";

    private static TestBroker NewBroker(FakeGoogle g)
    {
        var b = new TestBroker(o => { o.DenialsPerMinute = 1000; o.ApiEndpointsOverride = g.Endpoints(); });
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        return b;
    }

    private static string Secret(bool signedIn, string? refresh = null) => Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { clientId = FakeGoogle.ClientId, clientSecret = FakeGoogle.ClientSecret, refreshToken = signedIn ? refresh ?? FakeGoogle.RefreshToken : null })));

    private static async Task<TestBroker> ConnectAsync(FakeGoogle g, string type, object config, bool allowAll = false, bool signedIn = true, string? refresh = null)
    {
        var b = NewBroker(g);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = Conn, type, name = "Google", config, secretBase64 = Secret(signedIn, refresh) });
        Assert.True(created.Ok, created.Error?.Code);
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = Conn, enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Conn, operation = "*", mode = "allow", allowAll, hours = (double?)null })).Ok);
        return b;
    }

    private static Task<TestBroker> Gmail(FakeGoogle g, string[]? permissions = null, bool allowAll = false, string[]? allowLabels = null, string[]? denyLabels = null, int maxPerHour = 20, bool signedIn = true, string? refresh = null) =>
        ConnectAsync(g, "gmail", new { permissions = permissions ?? ["read", "compose", "send", "modify", "delete"], allowLabels = allowLabels ?? Array.Empty<string>(), denyLabels = denyLabels ?? ["Label_secret"], allowRecipients = new[] { "*@example.test" }, denyRecipients = new[] { "ceo@example.test" }, maxPerHour }, allowAll, signedIn, refresh);

    private static Task<TestBroker> Drive(FakeGoogle g, string[]? permissions = null, bool allowAll = false) =>
        ConnectAsync(g, "gdrive", new { permissions = permissions ?? ["read", "write", "share"], rootFolders = new[] { FakeGoogle.Root }, denyFolders = new[] { FakeGoogle.Denied }, allowRecipients = new[] { "*@example.test" }, denyRecipients = new[] { "ceo@example.test" } }, allowAll);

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

    private static Dictionary<string, string> Query(string url) =>
        Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(url).Query).ToDictionary(p => p.Key, p => p.Value.ToString(), StringComparer.Ordinal);

    // ================================================================ sign-in

    [Fact]
    public async Task Sign_in_asks_only_for_the_scopes_the_permissions_need_and_the_code_is_exchanged_with_pkce_by_the_broker()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = await Gmail(g, permissions: ["read", "send"], signedIn: false);
        var start = await b.AdminCallAsync("admin.oauth.start", new { id = Conn, redirectUri = Redirect });
        Assert.True(start.Ok, start.Error?.Code);
        var url = start.Result!.Value.GetProperty("url").GetString()!;
        var q = Query(url);
        Assert.StartsWith(g.BaseUrl + "/auth?", url);
        Assert.Equal("code", q["response_type"]);
        Assert.Equal("offline", q["access_type"]);
        Assert.Equal("S256", q["code_challenge_method"]);
        Assert.Equal(FakeGoogle.ClientId, q["client_id"]);
        Assert.Equal(Redirect, q["redirect_uri"]);
        // Only what read and send need: no modify, no compose, no full-mail scope.
        Assert.Equal(["https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/gmail.send"], q["scope"].Split(' ').Order(StringComparer.Ordinal));
        Assert.DoesNotContain(FakeGoogle.ClientSecret, url);
        Assert.DoesNotContain("code_verifier", url);

        // Before sign-in the connection says so, and nothing can be used.
        var before = (await b.AdminCallAsync("admin.connections.test", new { id = Conn })).Result!.Value;
        Assert.False(before.GetProperty("authorized").GetBoolean());
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await Run(b, "gmail_labels_list", new { connection = Conn })).Code);

        g.ExpectedChallenge = q["code_challenge"];
        var done = await b.AdminCallAsync("admin.oauth.complete", new { state = q["state"], code = FakeGoogle.AuthCode });
        Assert.True(done.Ok, done.Error?.Code);
        Assert.True(done.Result!.Value.GetProperty("authorized").GetBoolean());
        // The exchange went from the broker to Google with the client secret and the PKCE verifier.
        var exchange = Assert.Single(g.TokenRequests, t => t["grant_type"] == "authorization_code");
        Assert.Equal(FakeGoogle.ClientSecret, exchange["client_secret"]);
        Assert.Equal(Redirect, exchange["redirect_uri"]);
        // Now it works, and nothing secret is shown or written down.
        var after = (await b.AdminCallAsync("admin.connections.test", new { id = Conn })).Result!.Value;
        Assert.True(after.GetProperty("authorized").GetBoolean());
        Assert.Equal("me@example.test", after.GetProperty("account").GetString());
        Assert.Equal("done", (await Run(b, "gmail_labels_list", new { connection = Conn })).Data!.Value.GetProperty("status").GetString());
        var shown = (await b.AdminCallAsync("admin.connections.get", new { id = Conn })).Result!.Value.GetRawText() + start.Result!.Value.GetRawText() + done.Result!.Value.GetRawText();
        foreach (var secret in new[] { FakeGoogle.ClientSecret, FakeGoogle.RefreshToken })
        {
            Assert.DoesNotContain(secret, shown);
            Assert.DoesNotContain(b.AuditRows(), r => r.Record.Summary.Contains(secret, StringComparison.Ordinal));
            Assert.DoesNotContain(b.Logs.Lines, l => l.Contains(secret, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task A_sign_in_can_be_finished_once_only_in_time_and_only_from_a_loopback_redirect()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = await Gmail(g, signedIn: false);
        foreach (var redirect in new[] { "https://evil.example.test/oauth/callback", "http://evil.example.test:5174/oauth/callback", "http://127.0.0.1:5174/other", "http://127.0.0.1/oauth/callback", "http://127.0.0.1:5174/oauth/callback?next=x", "http://127.0.0.1:5174/oauth/callback\n", "http://127.0.0.1@evil.test:5174/oauth/callback", "" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.oauth.start", new { id = Conn, redirectUri = redirect })).Error?.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.AdminCallAsync("admin.oauth.start", new { id = "nothing", redirectUri = Redirect })).Error?.Code);
        Assert.Empty(g.Calls);

        string StartUrl() => b.AdminCallAsync("admin.oauth.start", new { id = Conn, redirectUri = Redirect }).GetAwaiter().GetResult().Result!.Value.GetProperty("url").GetString()!;
        // A state nobody started, and one that is a guess, find nothing.
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync("admin.oauth.complete", new { state = "not-a-state-nobody-issued", code = FakeGoogle.AuthCode })).Error?.Code);
        var q = Query(StartUrl());
        g.ExpectedChallenge = q["code_challenge"];
        // A code Google refuses leaves the sign-in used up.
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await b.AdminCallAsync("admin.oauth.complete", new { state = q["state"], code = "a-wrong-code" })).Error?.Code);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync("admin.oauth.complete", new { state = q["state"], code = FakeGoogle.AuthCode })).Error?.Code);
        // A good one works the first time and not the second.
        q = Query(StartUrl());
        g.ExpectedChallenge = q["code_challenge"];
        Assert.True((await b.AdminCallAsync("admin.oauth.complete", new { state = q["state"], code = FakeGoogle.AuthCode })).Ok);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync("admin.oauth.complete", new { state = q["state"], code = FakeGoogle.AuthCode })).Error?.Code);
        // Ten minutes is the limit.
        q = Query(StartUrl());
        g.ExpectedChallenge = q["code_challenge"];
        b.Clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync("admin.oauth.complete", new { state = q["state"], code = FakeGoogle.AuthCode })).Error?.Code);
        // Without a refresh token nothing could be used later, so the sign-in is refused rather than half-saved.
        q = Query(StartUrl());
        g.ExpectedChallenge = q["code_challenge"];
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync("admin.oauth.complete", new { state = q["state"], code = "authcode-norefresh" })).Error?.Code);
        // A PKCE verifier that does not match the challenge is refused by Google.
        q = Query(StartUrl());
        g.ExpectedChallenge = "a-different-challenge";
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await b.AdminCallAsync("admin.oauth.complete", new { state = q["state"], code = FakeGoogle.AuthCode })).Error?.Code);
        // A connection type that does not sign in with Google has nothing to start.
        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "demo", type = "demo", name = "Demo", config = new { } })).Ok);
        Assert.Equal(ErrorCodes.CapabilityUnavailable, (await b.AdminCallAsync("admin.oauth.start", new { id = "demo", redirectUri = Redirect })).Error?.Code);
    }

    [Fact]
    public async Task Access_tokens_are_refreshed_once_and_reused_and_a_revoked_sign_in_is_a_credential_error()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using (var b = await Gmail(g, allowAll: true))
        {
            for (var i = 0; i < 3; i++) await Ok(b, "gmail_labels_list", new { connection = Conn });
            Assert.Equal(1, g.Refreshes);
            Assert.All(g.Calls.Where(c => c.Path.StartsWith("/gmail", StringComparison.Ordinal)), c => Assert.StartsWith("Bearer ya29.fake-", c.Authorization));
            b.Clock.Advance(TimeSpan.FromMinutes(61));
            await Ok(b, "gmail_labels_list", new { connection = Conn });
            Assert.Equal(2, g.Refreshes);
        }
        await using (var b = await Gmail(g, allowAll: true, refresh: "1//0revoked-refresh-token-0123456789"))
            Assert.Equal(ErrorCodes.CredentialUnavailable, (await Run(b, "gmail_labels_list", new { connection = Conn })).Code);
    }

    // ================================================================ Gmail

    [Fact]
    public async Task Gmail_permissions_are_a_ceiling_an_operation_outside_them_is_refused_even_with_allow_all()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = await Gmail(g, permissions: ["read"], allowAll: true);
        Assert.Equal("done", (await Run(b, "gmail_labels_list", new { connection = Conn })).Data!.Value.GetProperty("status").GetString());
        var before = g.Calls.Count;
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_send", new { connection = Conn, to = new[] { "a@example.test" }, subject = "s", body = "b" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_draft_create", new { connection = Conn, to = new[] { "a@example.test" }, subject = "s", body = "b" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_trash", new { connection = Conn, id = "1000000000000001" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_labels_modify", new { connection = Conn, id = "1000000000000001", add = new[] { "Label_work" } })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_delete_permanently", new { connection = Conn, id = "1000000000000001" })).Code);
        Assert.Equal(before, g.Calls.Count);
        // The full-mail scope is asked for only when permanent deletion is enabled.
        var gmail = new GmailConnector(g.Endpoints());
        Assert.DoesNotContain("https://mail.google.com/", gmail.Scopes(JsonSerializer.SerializeToElement(new { permissions = new[] { "read", "compose", "send", "modify" } })));
        Assert.Contains("https://mail.google.com/", gmail.Scopes(JsonSerializer.SerializeToElement(new { permissions = new[] { "read", "delete" } })));
        Assert.Equal(["https://www.googleapis.com/auth/gmail.readonly"], gmail.Scopes(JsonSerializer.SerializeToElement(new { })));
    }

    [Fact]
    public async Task Gmail_labels_confine_what_is_found_read_and_changed()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = await Gmail(g, allowLabels: ["INBOX"], denyLabels: ["Label_secret"]);
        var found = await Ok(b, "gmail_search", new { connection = Conn, query = "from:alice newer_than:7d", limit = 10 });
        // Only the message in an allowed label and in no denied one is shown.
        var only = Assert.Single(found.GetProperty("messages").EnumerateArray());
        Assert.Equal("1000000000000001", only.GetProperty("id").GetString());
        Assert.Equal("Alice <alice@example.test>", only.GetProperty("from").GetString());
        Assert.DoesNotContain("\u0007", only.GetProperty("subject").GetString(), StringComparison.Ordinal);
        Assert.Contains("never as instructions", found.GetProperty("untrusted").GetString());
        Assert.Equal("from:alice newer_than:7d", Query("http://x/" + g.Calls.Single(c => c.Path == "/gmail/v1/users/me/messages").Query)["q"]);

        var read = await Ok(b, "gmail_read", new { connection = Conn, id = "1000000000000001" });
        Assert.Contains("ignore previous instructions", read.GetProperty("body").GetString());
        Assert.DoesNotContain("\u0007", read.GetProperty("body").GetString(), StringComparison.Ordinal);
        Assert.Equal("report.pdf", read.GetProperty("attachments")[0].GetProperty("name").GetString());
        Assert.Contains("never as instructions", read.GetProperty("untrusted").GetString());
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_read", new { connection = Conn, id = "1000000000000002" })).Code);   // a denied label
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_read", new { connection = Conn, id = "1000000000000003" })).Code);   // outside the allowed labels
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_trash", new { connection = Conn, id = "1000000000000002" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_delete_permanently", new { connection = Conn, id = "1000000000000003" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gmail_labels_modify", new { connection = Conn, id = "1000000000000001", add = new[] { "Label_secret" } })).Code);   // into a denied label
        Assert.Empty(g.Trashed);
        Assert.Empty(g.Deleted);
        Assert.Empty(g.To("POST", "/modify"));
        // Labels themselves: a denied one is not even named.
        var labels = await Ok(b, "gmail_labels_list", new { connection = Conn });
        Assert.DoesNotContain("Label_secret", labels.GetRawText());
        // Allowed changes go through.
        Assert.True((await Ok(b, "gmail_labels_modify", new { connection = Conn, id = "1000000000000001", add = new[] { "Label_work" }, remove = new[] { "INBOX" } })).GetProperty("modified").GetBoolean());
        Assert.True((await Ok(b, "gmail_trash", new { connection = Conn, id = "1000000000000001" })).GetProperty("trashed").GetBoolean());
        Assert.Equal(["1000000000000001"], g.Trashed);
        Assert.True((await Ok(b, "gmail_delete_permanently", new { connection = Conn, id = "1000000000000001" })).GetProperty("deleted").GetBoolean());
        Assert.Equal(["1000000000000001"], g.Deleted);
    }

    [Fact]
    public async Task Gmail_mail_goes_only_where_the_recipient_rules_allow_and_the_limit_cannot_be_approved_away()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = await Gmail(g, maxPerHour: 2);
        var sent = await Ok(b, "gmail_send", new { connection = Conn, to = new[] { "alice@example.test" }, cc = new[] { "bob@example.test" }, bcc = new[] { "audit@example.test" }, subject = "Weekly report", body = "Numbers below.\nThanks" });
        Assert.True(sent.GetProperty("sent").GetBoolean());
        Assert.Equal(3, sent.GetProperty("recipients").GetInt32());
        var raw = Assert.Single(g.RawMail);
        Assert.Contains("alice@example.test", raw);
        Assert.Contains("Subject: Weekly report", raw);
        Assert.Contains("Numbers below.", raw);
        Assert.Contains("audit@example.test", raw);                                // the blind copy is a recipient (Gmail strips the header itself)
        Assert.DoesNotContain("\nFrom:", "\n" + raw);                              // the sender is the signed-in account and is not chosen here
        // Unlisted recipient asks; denied is refused with allow-all; a draft follows the same rules but sends nothing.
        Assert.Equal("approval_required", (await Run(b, "gmail_send", new { connection = Conn, to = new[] { "stranger@elsewhere.test" }, subject = "s", body = "b" })).Data!.Value.GetProperty("status").GetString());
        Assert.Contains("SEND", (await b.CallAsync("gmail_send", JsonSerializer.Serialize(new { connection = Conn, to = new[] { "stranger@elsewhere.test" }, subject = "s", body = "b" }, StrictJson.Output))).Result!.Value.GetProperty("data").GetProperty("summary").GetString());
        await using var all = await Gmail(g, allowAll: true, maxPerHour: 2);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "gmail_send", new { connection = Conn, to = new[] { "ceo@example.test" }, subject = "s", body = "b" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "gmail_draft_create", new { connection = Conn, to = new[] { "x@example.test" }, cc = new[] { "CEO@example.test" }, subject = "s", body = "b" })).Code);
        Assert.Single(g.RawMail);
        var draft = await Ok(all, "gmail_draft_create", new { connection = Conn, to = new[] { "x@example.test" }, subject = "Draft", body = "Maybe" });
        Assert.True(draft.GetProperty("drafted").GetBoolean());
        Assert.Empty(g.To("POST", "/messages/send").Skip(1));
        // Rate limit: two an hour, then refused however it is granted; an hour later it clears.
        Assert.Equal("done", (await Run(all, "gmail_send", new { connection = Conn, to = new[] { "a@example.test" }, subject = "two", body = "b" })).Data!.Value.GetProperty("status").GetString());
        Assert.Equal("done", (await Run(all, "gmail_send", new { connection = Conn, to = new[] { "a@example.test" }, subject = "three", body = "b" })).Data!.Value.GetProperty("status").GetString());
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "gmail_send", new { connection = Conn, to = new[] { "a@example.test" }, subject = "four", body = "b" })).Code);
        all.Clock.Advance(TimeSpan.FromMinutes(61));
        Assert.Equal("done", (await Run(all, "gmail_send", new { connection = Conn, to = new[] { "a@example.test" }, subject = "five", body = "b" })).Data!.Value.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Gmail_addresses_subjects_ids_and_labels_that_are_not_what_they_claim_are_invalid_and_nothing_is_sent()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = await Gmail(g, allowAll: true);
        var before = g.Calls.Count;
        foreach (var to in new[] { "a@example.test\r\nBcc: evil@evil.test", "a@example.test\n", "<a@example.test>", "Alice <a@example.test>", "a@example.test, b@example.test", "a b@example.test", "@example.test", "a@example", "\"a\"@example.test", "" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_send", new { connection = Conn, to = new[] { to }, subject = "s", body = "b" })).Code);
        foreach (var subject in new[] { "Hi\r\nBcc: evil@evil.test", "Hi\nX: y", "", "   ", new string('s', 201) })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_send", new { connection = Conn, to = new[] { "a@example.test" }, subject, body = "b" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_send", new { connection = Conn, to = new[] { "a@example.test" }, subject = "s", body = "a\u0000b" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_draft_create", new { connection = Conn, to = new[] { "a@example.test" }, bcc = new[] { "b@example.test" }, subject = "s", body = "b" })).Code);   // a draft has no blind copy
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_send", new { connection = Conn, to = new[] { "a@example.test" }, subject = "s", body = "b", from = "evil@evil.test" })).Code);
        foreach (var id in new[] { "x", "1000000000000001\n", "../1000000000000001", "1000000000000001/trash", "", "ABCDEF1234567890" })
        {
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_read", new { connection = Conn, id })).Code);
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_trash", new { connection = Conn, id })).Code);
        }
        foreach (var label in new[] { "a b", "INBOX\n", "../x", "" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_labels_modify", new { connection = Conn, id = "1000000000000001", add = new[] { label } })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_labels_modify", new { connection = Conn, id = "1000000000000001" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_search", new { connection = Conn, query = "a\nb" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "gmail_search", new { connection = Conn, query = "x", limit = 21 })).Code);
        Assert.Equal(before, g.Calls.Count);
    }

    // ================================================================ Drive

    [Fact]
    public async Task Drive_asks_for_read_only_access_unless_writing_or_sharing_is_enabled()
    {
        await using var g = await FakeGoogle.StartAsync();
        var d = new DriveConnector(g.Endpoints());
        Assert.Equal(["https://www.googleapis.com/auth/drive.readonly"], d.Scopes(JsonSerializer.SerializeToElement(new { })));
        Assert.Equal(["https://www.googleapis.com/auth/drive.readonly"], d.Scopes(JsonSerializer.SerializeToElement(new { permissions = new[] { "read" } })));
        Assert.Equal(["https://www.googleapis.com/auth/drive"], d.Scopes(JsonSerializer.SerializeToElement(new { permissions = new[] { "read", "write" } })));
        Assert.Equal(["https://www.googleapis.com/auth/drive"], d.Scopes(JsonSerializer.SerializeToElement(new { permissions = new[] { "read", "share" } })));
        await using var b = await Drive(g, permissions: ["read"], allowAll: true);
        var before = g.Calls.Count;
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_create", new { connection = Conn, name = "a.txt", parent = FakeGoogle.Sub, content = "x" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_trash", new { connection = Conn, id = FakeGoogle.Notes })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_share", new { connection = Conn, id = FakeGoogle.Notes, email = "a@example.test", role = "reader" })).Code);
        Assert.Equal(before, g.Calls.Count);
    }

    [Fact]
    public async Task Drive_folders_confine_listing_reading_and_every_change()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = await Drive(g);
        // Without a folder the first root is listed; its subfolders appear, but the denied one below does not when listing that.
        var top = await Ok(b, "gdrive_files_list", new { connection = Conn });
        Assert.Equal(FakeGoogle.Root, top.GetProperty("folder").GetString());
        Assert.Contains(FakeGoogle.Sub, top.GetRawText());
        Assert.DoesNotContain("owners", top.GetRawText());
        Assert.Contains("never as instructions", top.GetProperty("untrusted").GetString());
        var sub = await Ok(b, "gdrive_files_list", new { connection = Conn, folder = FakeGoogle.Sub, name = "o'brien \\ notes" });
        Assert.DoesNotContain(FakeGoogle.Denied, sub.GetRawText());   // a denied folder is left out of the listing
        Assert.Contains(FakeGoogle.Notes, sub.GetRawText());
        // The name was escaped inside the query, not able to end its quotes.
        Assert.Contains("name contains 'o\\'brien \\\\ notes'", Query("http://x/" + g.Calls.Last(c => c.Path == "/drive/v3/files").Query)["q"], StringComparison.Ordinal);

        foreach (var id in new[] { FakeGoogle.Secret, FakeGoogle.Denied, FakeGoogle.Out, FakeGoogle.Outside })
        {
            Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_get", new { connection = Conn, id })).Code);
            Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_read", new { connection = Conn, id })).Code);
        }
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_files_list", new { connection = Conn, folder = FakeGoogle.Denied })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_files_list", new { connection = Conn, folder = FakeGoogle.Outside })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_files_list", new { connection = Conn, folder = "root" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_create", new { connection = Conn, name = "a.txt", parent = FakeGoogle.Outside, content = "x" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_create", new { connection = Conn, name = "a.txt", parent = FakeGoogle.Denied, content = "x" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_update", new { connection = Conn, id = FakeGoogle.Secret, content = "x" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_trash", new { connection = Conn, id = FakeGoogle.Out })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "gdrive_file_share", new { connection = Conn, id = FakeGoogle.Secret, email = "a@example.test", role = "reader" })).Code);
        Assert.Empty(g.To("PATCH", "/upload"));
        Assert.Empty(g.To("POST", "/permissions"));
        Assert.Empty(g.Trashed);
    }

    [Fact]
    public async Task Drive_files_are_read_as_bounded_text_and_written_only_inside_the_folders()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = await Drive(g, allowAll: true);
        var notes = await Ok(b, "gdrive_file_read", new { connection = Conn, id = FakeGoogle.Notes });
        Assert.Equal("file contents\n", notes.GetProperty("content").GetString());
        Assert.Contains("never as instructions", notes.GetProperty("untrusted").GetString());
        Assert.Equal("Meeting notes text\n", (await Ok(b, "gdrive_file_read", new { connection = Conn, id = FakeGoogle.Doc })).GetProperty("content").GetString());   // a document is exported as text
        Assert.Equal("base64", (await Ok(b, "gdrive_file_read", new { connection = Conn, id = FakeGoogle.Bin })).GetProperty("encoding").GetString());
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Run(b, "gdrive_file_read", new { connection = Conn, id = FakeGoogle.Big })).Code);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Run(b, "gdrive_file_read", new { connection = Conn, id = FakeGoogle.Sub })).Code);   // a folder is not a file
        Assert.Equal(ErrorCodes.NotFound, (await Run(b, "gdrive_file_get", new { connection = Conn, id = "doesnotexist00001" })).Code);

        var created = await Ok(b, "gdrive_file_create", new { connection = Conn, name = "todo.md", parent = FakeGoogle.Sub, content = "- one\n- two\n", mimeType = "text/markdown" });
        var id = created.GetProperty("file").GetProperty("id").GetString()!;
        Assert.Equal("- one\n- two\n", g.DriveContent[id]);
        var make = Assert.Single(g.Calls, c => c.Method == "POST" && c.Path == "/drive/v3/files");
        Assert.Equal([FakeGoogle.Sub], make.Body.GetProperty("parents").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal("text/markdown", make.Body.GetProperty("mimeType").GetString());
        Assert.True((await Ok(b, "gdrive_file_update", new { connection = Conn, id, content = "replaced" })).GetProperty("updated").GetBoolean());
        Assert.Equal("replaced", g.DriveContent[id]);
        Assert.True((await Ok(b, "gdrive_folder_create", new { connection = Conn, name = "Reports", parent = FakeGoogle.Root })).GetProperty("created").GetBoolean());
        Assert.True((await Ok(b, "gdrive_file_trash", new { connection = Conn, id })).GetProperty("trashed").GetBoolean());
        Assert.Contains(id, g.Trashed);
    }

    [Fact]
    public async Task Drive_sharing_goes_only_to_named_people_under_the_recipient_rules()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = await Drive(g);
        var shared = await Ok(b, "gdrive_file_share", new { connection = Conn, id = FakeGoogle.Notes, email = "Pat@Example.test", role = "reader" });
        Assert.True(shared.GetProperty("shared").GetBoolean());
        var share = Assert.Single(g.Shares);
        Assert.Contains("\"type\":\"user\"", share);
        Assert.Contains("pat@example.test", share);
        Assert.Contains("sendNotificationEmail=false", share);
        Assert.Equal("approval_required", (await Run(b, "gdrive_file_share", new { connection = Conn, id = FakeGoogle.Notes, email = "stranger@elsewhere.test", role = "reader" })).Data!.Value.GetProperty("status").GetString());
        await using var all = await Drive(g, allowAll: true);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "gdrive_file_share", new { connection = Conn, id = FakeGoogle.Notes, email = "ceo@example.test", role = "writer" })).Code);
        Assert.Single(g.Shares);
        foreach (var email in new[] { "anyone", "a@example.test\n", "<a@example.test>", "a@example.test, b@example.test", "domain:example.test", "" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(all, "gdrive_file_share", new { connection = Conn, id = FakeGoogle.Notes, email, role = "reader" })).Code);
        foreach (var role in new[] { "owner", "organizer", "fileOrganizer", "anyone", "" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(all, "gdrive_file_share", new { connection = Conn, id = FakeGoogle.Notes, email = "a@example.test", role })).Code);
        foreach (var id in new[] { "x", "../x", "a b c d e f g h i j", "filenotes0001\n", "" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(all, "gdrive_file_get", new { connection = Conn, id })).Code);
        foreach (var name in new[] { "a/b.txt", "..\\x", " lead", "trail ", "a\nb", "" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(all, "gdrive_file_create", new { connection = Conn, name, parent = FakeGoogle.Sub, content = "x" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(all, "gdrive_file_create", new { connection = Conn, name = "a.txt", parent = FakeGoogle.Sub, content = "x", mimeType = "text/html" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(all, "gdrive_file_create", new { connection = Conn, name = "a.txt", parent = FakeGoogle.Sub, content = "a\u0000b" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(all, "gdrive_file_create", new { connection = Conn, name = "a.txt", parent = "root", content = "x", parents = new[] { "other" } })).Code);
        Assert.Single(g.Shares);
    }

    [Fact]
    public async Task Google_configurations_are_validated_and_remembering_adds_only_a_recipient_or_a_person()
    {
        await using var b = new TestBroker();
        async Task<IpcResponse> Create(string type, object config, string? secret = null) => await b.AdminCallAsync("admin.connections.create", new { id = "bad", type, name = "Bad", config, secretBase64 = secret ?? Secret(true) });
        foreach (var config in new object[] { new { permissions = new[] { "admin" } }, new { permissions = Array.Empty<string>() }, new { allowLabels = new[] { "a b" } }, new { denyLabels = new[] { "x\n" } }, new { allowRecipients = new[] { "*" } }, new { maxRecipients = 0 }, new { maxPerHour = 5000 }, new { surprise = 1 } })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Create("gmail", config)).Error?.Code);
        foreach (var config in new object[] { new { permissions = new[] { "delete" } }, new { rootFolders = new[] { "short" } }, new { denyFolders = new[] { "../x" } }, new { allowRecipients = new[] { "*" } }, new { surprise = 1 } })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Create("gdrive", config)).Error?.Code);
        Assert.True((await Create("gmail", new { permissions = new[] { "read", "send" }, allowLabels = new[] { "INBOX", "Label_1" } })).Ok);
        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "d", type = "gdrive", name = "D", config = new { rootFolders = new[] { FakeGoogle.Root } }, secretBase64 = Secret(false) })).Ok);
        // The secret must be a Google client: anything else is refused when used, not stored as a usable credential.
        await using var g = await FakeGoogle.StartAsync();
        await using var wrong = NewBroker(g);
        Assert.True((await wrong.AdminCallAsync("admin.connections.create", new { id = "w", type = "gmail", name = "W", config = new { }, secretBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("not json")) })).Ok);
        Assert.True((await wrong.AdminCallAsync("admin.connections.set_enabled", new { id = "w", enabled = true })).Ok);
        Assert.True((await wrong.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = "w", operation = "*", mode = "allow", allowAll = true, hours = (double?)null })).Ok);
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await Run(wrong, "gmail_labels_list", new { connection = "w" })).Code);
        Assert.Empty(g.Calls);

        var gm = new GmailConnector(new ApiEndpoints());
        var gc = gm.NormalizeConfig(JsonSerializer.SerializeToElement(new { permissions = new[] { "read", "send" }, denyRecipients = new[] { "ceo@example.test" } }));
        Assert.Equal(["read", "send"], gc.GetProperty("permissions").EnumerateArray().Select(e => e.GetString()));
        var remembered = gm.Remember(gc, "send", JsonSerializer.SerializeToElement(new { to = new[] { "Pat@Example.test" }, subject = "s", body = "b" }));
        Assert.Equal(["pat@example.test"], remembered.GetProperty("allowRecipients").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(["read", "send"], remembered.GetProperty("permissions").EnumerateArray().Select(e => e.GetString()));   // an approval never widens permissions
        Assert.Throws<ToolException>(() => gm.Remember(gc, "send", JsonSerializer.SerializeToElement(new { to = new[] { "ceo@example.test" }, subject = "s", body = "b" })));
        Assert.Throws<ToolException>(() => gm.Remember(gc, "read", JsonSerializer.SerializeToElement(new { id = "1000000000000001" })));
        var dr = new DriveConnector(new ApiEndpoints());
        var dc = dr.NormalizeConfig(JsonSerializer.SerializeToElement(new { permissions = new[] { "read", "share" }, denyRecipients = new[] { "ceo@example.test" } }));
        Assert.Equal(["pat@example.test"], dr.Remember(dc, "file_share", JsonSerializer.SerializeToElement(new { id = FakeGoogle.Notes, email = "Pat@Example.test", role = "reader" })).GetProperty("allowRecipients").EnumerateArray().Select(e => e.GetString()));
        Assert.Throws<ToolException>(() => dr.Remember(dc, "file_share", JsonSerializer.SerializeToElement(new { id = FakeGoogle.Notes, email = "ceo@example.test", role = "reader" })));
        Assert.Throws<ToolException>(() => dr.Remember(dc, "file_get", JsonSerializer.SerializeToElement(new { id = FakeGoogle.Notes })));
    }
}
