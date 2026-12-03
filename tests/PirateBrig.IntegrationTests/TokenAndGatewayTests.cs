using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Admin;
using PirateBrig.Core;
using PirateBrig.Gateway;
using PirateBrig.Tests;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Hosting;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// Bearer tokens for remote AI clients and the HTTPS gateway that carries them (ADR 028). The broker runs with the
/// synthetic provider; the gateway listens on loopback only.
/// </summary>
public class TokenAndGatewayTests
{
    private const string Client = "client-laptop";

    /// <summary>A broker whose gateway endpoint admits this test process, with one token-only client granted observer access.</summary>
    private static async Task<(TestBroker Broker, string Token, string TokenId)> ArrangeAsync(bool gatewayIsThisAccount = true)
    {
        var b = new TestBroker(o => o.GatewayIdentities = [gatewayIsThisAccount ? TestBroker.CurrentSid : "S-1-5-21-1-2-3-1001"]).Seed();
        var created = await b.AdminCallAsync(TokenAdmin.Create, new { principalId = Client, label = "Laptop" });
        Assert.True(created.Ok, created.Error?.Code);
        foreach (var action in RoleBundles.Observer)
            b.Runtime.Security.AddRule(new PolicyRule("r-" + Guid.NewGuid().ToString("N")[..16], Client, "allow", action, "id:" + TestBroker.Linux, "*", true));
        return (b, created.Result!.Value.GetProperty("token").GetString()!, created.Result.Value.GetProperty("id").GetString()!);
    }

    private static async Task<BrokerClient> GatewayEndpointAsync(TestBroker b, string? token)
    {
        var c = await BrokerClient.ConnectAsync(b.Options.GatewayPipeName, null, TimeSpan.FromSeconds(5), CancellationToken.None);
        c.ClientToken = token;
        return c;
    }

    private static Task<IpcResponse> List(BrokerClient c) => c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None);

    [Fact]
    public async Task A_token_is_shown_once_stored_only_as_a_digest_and_identifies_its_client()
    {
        var (b, token, id) = await ArrangeAsync();
        await using var _ = b;
        Assert.Equal(60, token.Length);
        Assert.StartsWith("pbt_" + id + "_", token);

        // The client exists only through its token: no operating-system account stands behind it.
        var principal = b.Runtime.Security.Get(Client)!;
        Assert.Equal(TokenStore.BindingKind, principal.BindingKind);
        Assert.Null(b.Runtime.Security.FindByIdentity(Client));

        await using var client = await GatewayEndpointAsync(b, token);
        var call = await TestBroker.CallAsync(client, "inventory_list");
        Assert.True(call.Ok, call.Error?.Code);
        var data = call.Result!.Value.GetRawText();
        Assert.Contains(TestBroker.Linux, data);
        Assert.DoesNotContain(TestBroker.Hidden, data); // the client's own grants apply, not the gateway's or anyone else's
        Assert.Contains(b.AuditRows(), a => a.Record.PrincipalId == Client && a.Record.Tool == "inventory_list");

        // The secret is never shown again and is nowhere at rest or in any record.
        var list = await b.AdminCallAsync(TokenAdmin.List, new { });
        var secret = token[(5 + 12)..];
        var sinks = new Dictionary<string, string>
        {
            ["token list"] = list.Result!.Value.GetRawText(),
            ["audit"] = JsonSerializer.Serialize(b.AuditRows()),
            ["logs"] = string.Join("\n", b.Logs.Lines),
            ["status"] = JsonSerializer.Serialize(b.Runtime.Status()),
        };
        foreach (var file in Directory.EnumerateFiles(b.DataDirectory, "*", SearchOption.AllDirectories))
        {
            using var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var m = new MemoryStream(); s.CopyTo(m);
            sinks["file " + Path.GetFileName(file)] = Encoding.Latin1.GetString(m.ToArray());
        }
        foreach (var (name, text) in sinks) Assert.False(text.Contains(secret, StringComparison.Ordinal), name + " contains the token secret");
        Assert.Contains("\"label\":\"Laptop\"", sinks["token list"]);
        Assert.DoesNotContain("sha256", sinks["token list"], StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Unknown_wrong_expired_and_revoked_tokens_are_refused_identically_and_revocation_is_immediate()
    {
        var (b, token, id) = await ArrangeAsync();
        await using var _ = b;
        var expiring = (await b.AdminCallAsync(TokenAdmin.Create, new { principalId = Client, label = "Short", expiresInDays = 1 })).Result!.Value.GetProperty("token").GetString()!;

        async Task<ToolError> Refusal(string? t) { await using var c = await GatewayEndpointAsync(b, t); var r = await List(c); Assert.False(r.Ok); return r.Error!; }

        var wrongSecret = token[..^1] + (token[^1] == 'A' ? 'B' : 'A');
        var unknownId = "pbt_" + new string('0', 12) + token[16..];
        b.Clock.Advance(TimeSpan.FromDays(2));
        var refusals = new[] { await Refusal(null), await Refusal(""), await Refusal("not-a-token"), await Refusal(wrongSecret), await Refusal(unknownId), await Refusal(expiring) };
        Assert.All(refusals, e => { Assert.Equal(ErrorCodes.Unauthorized, e.Code); Assert.Equal(refusals[0].Message, e.Message); });

        // A token without an expiry still works, on a connection that stays open across the revocation.
        await using var open = await GatewayEndpointAsync(b, token);
        Assert.True((await List(open)).Ok);
        var revoked = await b.AdminCallAsync(TokenAdmin.Revoke, new { id });
        Assert.True(revoked.Result!.Value.GetProperty("revoked").GetBoolean());
        Assert.Equal(ErrorCodes.Unauthorized, (await List(open)).Error!.Code);
        Assert.False((await b.AdminCallAsync(TokenAdmin.Revoke, new { id })).Result!.Value.GetProperty("revoked").GetBoolean());
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync(TokenAdmin.Revoke, new { id = "../x" })).Error!.Code);

        // Disabling the client identity cuts every token it has.
        var second = (await b.AdminCallAsync(TokenAdmin.Create, new { principalId = Client, label = "Second" })).Result!.Value.GetProperty("token").GetString()!;
        await using var again = await GatewayEndpointAsync(b, second);
        Assert.True((await List(again)).Ok);
        b.Runtime.Security.SetStatus(Client, "disabled");
        Assert.Equal(ErrorCodes.Unauthorized, (await List(again)).Error!.Code);
        Assert.Contains(b.AuditRows(), a => a.Record.Channel == "gateway" && a.Record.Authorization == "denied");
    }

    [Fact]
    public async Task A_token_is_meaningless_on_the_agent_and_admin_channels_and_a_session_on_the_gateway_endpoint()
    {
        var (b, token, _) = await ArrangeAsync();
        await using var __ = b;

        // On the local agent channel the token is how an agent is told apart (ADR 030), so a valid one is served as its own agent
        // and an unenrolled client is refused even though it runs as an allowed account.
        await using var agent = await b.AgentRawAsync();
        Assert.Equal(ErrorCodes.Unauthorized, (await List(agent)).Error!.Code);
        agent.ClientToken = token[..^1] + (token[^1] == 'A' ? 'B' : 'A');
        Assert.Equal(ErrorCodes.Unauthorized, (await List(agent)).Error!.Code);
        agent.ClientToken = token;
        Assert.True((await List(agent)).Ok);

        await using var admin = await b.AdminAsync();
        admin.ClientToken = token;
        Assert.Equal(ErrorCodes.InvalidArgument, (await admin.SendAsync(AdminMethods.Status, new { }, CancellationToken.None)).Error!.Code);

        await using var gateway = await GatewayEndpointAsync(b, token);
        gateway.Session = b.Session();
        Assert.Equal(ErrorCodes.InvalidArgument, (await List(gateway)).Error!.Code);
        // No administrative method is reachable through the gateway endpoint, token or not.
        gateway.Session = null;
        Assert.Equal(ErrorCodes.InvalidArgument, (await gateway.SendAsync(AdminMethods.Status, new { }, CancellationToken.None)).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await gateway.SendAsync(TokenAdmin.Create, new { principalId = "x", label = "x" }, CancellationToken.None)).Error!.Code);
    }

    [Fact]
    public async Task Only_the_gateway_account_may_forward_tokens()
    {
        // The gateway identity is some other account. This process holds a valid token and can reach the endpoint
        // (it owns the pipe), and is still refused: holding a token is not enough to speak on the gateway's channel.
        var (b, token, _) = await ArrangeAsync(gatewayIsThisAccount: false);
        await using var __ = b;
        await using var c = await GatewayEndpointAsync(b, token);
        Assert.Equal(ErrorCodes.Unauthorized, (await List(c)).Error!.Code);
        Assert.DoesNotContain(b.AuditRows(), a => a.Record.PrincipalId == Client && a.Record.Outcome == "success");
    }

    [Fact]
    public async Task The_endpoint_does_not_exist_unless_a_gateway_identity_is_configured()
    {
        await using var b = new TestBroker().Seed();
        await Assert.ThrowsAnyAsync<Exception>(async () => { await using var c = await BrokerClient.ConnectAsync(b.Options.GatewayPipeName, null, TimeSpan.FromMilliseconds(500), CancellationToken.None); });
        Assert.Contains("\"gateway\":\"off\"", JsonSerializer.Serialize(b.Runtime.Status()));
    }

    [Fact]
    public async Task Guessing_one_token_is_slowed_without_locking_out_another()
    {
        var (b, token, id) = await ArrangeAsync();
        await using var _ = b;
        var guess = "pbt_" + id + "_" + new string('A', 43);
        await using var attacker = await GatewayEndpointAsync(b, guess);
        string? last = null;
        for (var i = 0; i < b.Options.DenialsPerMinute + 5; i++) last = (await List(attacker)).Error!.Code;
        Assert.Equal(ErrorCodes.RateLimited, last);

        // The delay is on that token id, so a correct presentation of it waits too; other clients are unaffected.
        var other = (await b.AdminCallAsync(TokenAdmin.Create, new { principalId = "client-desktop", label = "Desktop" })).Result!.Value.GetProperty("token").GetString()!;
        await using var bystander = await GatewayEndpointAsync(b, other);
        Assert.True((await List(bystander)).Ok);
        b.Clock.Advance(TimeSpan.FromMinutes(2));
        await using var owner = await GatewayEndpointAsync(b, token);
        Assert.True((await List(owner)).Ok);
    }

    [Fact]
    public async Task Creating_a_token_validates_its_input_and_token_changes_are_covered_by_the_tamper_seal()
    {
        await using var b = new TestBroker(o => o.GatewayIdentities = [TestBroker.CurrentSid]);
        await using var admin = await b.AdminRawAsync();
        async Task<JsonElement> Login() { admin.Session = null; var r = await admin.SendAsync("admin.auth.login", new { password = TestBroker.AdminPassword }, CancellationToken.None); admin.Session = r.Result!.Value.GetProperty("session").GetString(); return r.Result.Value; }
        Task<IpcResponse> Send(string m, object p) => admin.SendAsync(m, p, CancellationToken.None);

        // A seal written before any token existed is still intact: adding the feature did not disturb it.
        Assert.Equal("intact", (await Login()).GetProperty("sealStatus").GetString());

        Assert.Equal(ErrorCodes.InvalidArgument, (await Send(TokenAdmin.Create, new { principalId = "Bad Id", label = "x" })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Send(TokenAdmin.Create, new { principalId = Client, label = "" })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Send(TokenAdmin.Create, new { principalId = Client, label = "x", expiresInDays = 0 })).Error!.Code);
        Assert.Empty(b.Runtime.Tokens.List());

        var created = await Send(TokenAdmin.Create, new { principalId = Client, label = "Laptop" });
        var id = created.Result!.Value.GetProperty("id").GetString()!;
        Assert.Equal("intact", (await Login()).GetProperty("sealStatus").GetString());
        Assert.True((await Send(TokenAdmin.Revoke, new { id })).Ok);
        Assert.Equal("intact", (await Login()).GetProperty("sealStatus").GetString());

        // Un-revoking a token behind the broker's back is exactly what an intruder would do.
        b.Runtime.Database.Write(db => db.Exec("UPDATE client_tokens SET revoked_at=NULL"));
        var login = await Login();
        Assert.Equal("modified", login.GetProperty("sealStatus").GetString());
        Assert.Equal(["identities"], login.GetProperty("modifiedGroups").EnumerateArray().Select(g => g.GetString()));
    }

    // ---------------------------------------------------------------- HTTP gateway

    private sealed class RunningGateway(WebApplication app) : IAsyncDisposable
    {
        public Uri Url { get; } = new(app.Urls.First());
        public Uri Mcp => new(Url, "/mcp");
        public async ValueTask DisposeAsync() { await app.StopAsync(); await app.DisposeAsync(); }
    }

    private static async Task<RunningGateway> StartGatewayAsync(TestBroker b)
    {
        var app = GatewayApp.Build(new GatewaySettings(b.Options.GatewayPipeName, null, "127.0.0.1", 0, null, null, []));
        await app.StartAsync();
        return new RunningGateway(app);
    }

    private static async Task<McpClient> McpAsync(RunningGateway g, string token) =>
        await McpClient.CreateAsync(new HttpClientTransport(new HttpClientTransportOptions
        {
            Endpoint = g.Mcp, TransportMode = HttpTransportMode.StreamableHttp, AdditionalHeaders = new Dictionary<string, string> { ["Authorization"] = "Bearer " + token },
        }));

    [Fact]
    public async Task An_mcp_client_works_through_the_gateway_with_its_own_grants()
    {
        var (b, token, id) = await ArrangeAsync();
        await using var _ = b;
        await using var gateway = await StartGatewayAsync(b);
        b.Runtime.EnabledPhase = 2;

        await using (var mcp = await McpAsync(gateway, token))
        {
            var tools = await mcp.ListToolsAsync();
            // Discovery is filtered by this client's grants: observer access without logs shows eleven of the twelve read tools.
            Assert.Equal(11, tools.Count);
            Assert.Contains(tools, t => t.Name == "inventory_list");

            var result = await mcp.CallToolAsync("inventory_list", new Dictionary<string, object?>());
            Assert.NotEqual(true, result.IsError);
            var text = string.Join("|", result.Content.OfType<TextContentBlock>().Select(t => t.Text));
            Assert.Contains(TestBroker.Linux, text);
            Assert.DoesNotContain(TestBroker.Hidden, text);

            // The broker's closed schemas still decide: an extra field is rejected there, not ignored on the way.
            var forged = await mcp.CallToolAsync("health_get", new Dictionary<string, object?> { ["resourceId"] = TestBroker.Linux, ["approved"] = true });
            Assert.True(forged.IsError);
            var hidden = await mcp.CallToolAsync("health_get", new Dictionary<string, object?> { ["resourceId"] = TestBroker.Hidden });
            Assert.True(hidden.IsError);

            // Revocation reaches a client that is already connected.
            Assert.True((await b.AdminCallAsync(TokenAdmin.Revoke, new { id })).Ok);
            await Assert.ThrowsAnyAsync<Exception>(async () => await mcp.CallToolAsync("inventory_list", new Dictionary<string, object?>()));
        }
        Assert.Contains(b.AuditRows(), a => a.Record.PrincipalId == Client && a.Record.Tool == "inventory_list" && a.Record.Outcome == "success");
    }

    [Fact]
    public async Task The_gateway_answers_401_without_a_good_token_and_refuses_browsers_other_hosts_and_other_paths()
    {
        var (b, token, _) = await ArrangeAsync();
        await using var __ = b;
        await using var gateway = await StartGatewayAsync(b);
        using var http = new HttpClient();
        const string Initialize = """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}""";

        async Task<HttpResponseMessage> Post(string? bearer, Action<HttpRequestMessage>? change = null, string path = "/mcp")
        {
            var request = new HttpRequestMessage(HttpMethod.Post, new Uri(gateway.Url, path)) { Content = new StringContent(Initialize, Encoding.UTF8, "application/json") };
            request.Headers.Accept.ParseAdd("application/json, text/event-stream");
            if (bearer is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            change?.Invoke(request);
            return await http.SendAsync(request);
        }

        foreach (var bad in new[] { null, "", "not-a-token", token[..^1] + (token[^1] == 'A' ? 'B' : 'A'), "pbt_" + new string('0', 12) + token[16..] })
        {
            using var r = await Post(bad);
            Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
            Assert.Equal("Bearer", r.Headers.WwwAuthenticate.ToString());
            Assert.Equal(0, r.Content.Headers.ContentLength ?? 0);
        }

        using (var ok = await Post(token))
        {
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
            Assert.False(ok.Headers.Contains("Access-Control-Allow-Origin"));
            Assert.False(ok.Headers.Contains("Server"));
            Assert.DoesNotContain(token, await ok.Content.ReadAsStringAsync());
        }

        using (var browser = await Post(token, r => r.Headers.Add("Origin", "https://attacker.example.invalid"))) Assert.Equal(HttpStatusCode.Forbidden, browser.StatusCode);
        using (var rebinding = await Post(token, r => r.Headers.Host = "attacker.example.invalid")) Assert.Equal(HttpStatusCode.BadRequest, rebinding.StatusCode);
        using (var elsewhere = await Post(token, path: "/api/status")) Assert.Equal(HttpStatusCode.NotFound, elsewhere.StatusCode);
        using (var root = await http.GetAsync(gateway.Url)) Assert.Equal(HttpStatusCode.NotFound, root.StatusCode);

        // With the broker gone the gateway says so and reveals nothing else.
        await b.Runtime.DisposeAsync();
        using var down = await Post(token);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, down.StatusCode);
    }

    [Fact]
    public void The_gateway_refuses_to_start_exposed_without_tls_or_on_every_interface()
    {
        GatewaySettings S(string address, string? cert = null, string? key = null, bool wildcard = false, params string[] hosts) => new("piratebrig-gateway", null, address, 8443, cert, key, hosts, wildcard);

        Assert.Empty(S("127.0.0.1").Problems());
        Assert.Empty(S("192.0.2.10", "cert.pem", "key.pem", false, "piratebrig.example.invalid").Problems());
        Assert.NotEmpty(S("192.0.2.10").Problems());                                              // tokens over plain HTTP
        Assert.NotEmpty(S("192.0.2.10", "cert.pem").Problems());                                   // certificate without its key
        Assert.NotEmpty(S("192.0.2.10", "cert.pem", "key.pem").Problems());                        // no host allowlist
        Assert.NotEmpty(S("0.0.0.0", "cert.pem", "key.pem", false, "piratebrig.example.invalid").Problems()); // every interface, not asked for
        Assert.Empty(S("0.0.0.0", "cert.pem", "key.pem", true, "piratebrig.example.invalid").Problems());
        Assert.NotEmpty(S("piratebrig.example.invalid").Problems());
        Assert.Throws<InvalidOperationException>(() => GatewayApp.Build(S("192.0.2.10")));
    }
}
