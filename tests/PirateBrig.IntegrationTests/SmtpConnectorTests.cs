using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>A received message, as a real server would see it.</summary>
internal sealed record Received(string MailFrom, IReadOnlyList<string> RcptTo, string Data);

/// <summary>A minimal SMTP server on loopback, written for these tests. Optionally requires AUTH PLAIN, optionally speaks TLS from the first byte.</summary>
internal sealed class FakeSmtp : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly X509Certificate2? _certificate;
    private readonly Task _loop;
    public const string User = "mailer";
    public const string Password = "synthetic-smtp-password-01";
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
    public bool RequireAuth { get; init; }
    public ConcurrentQueue<Received> Messages { get; } = new();
    public ConcurrentQueue<string> Commands { get; } = new();
    public int Connections;

    public FakeSmtp(bool tls = false, bool requireAuth = false)
    {
        RequireAuth = requireAuth;
        if (tls)
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=fake-smtp.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            _certificate = X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null);
        }
        _listener.Start();
        _loop = Task.Run(AcceptAsync);
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                Interlocked.Increment(ref Connections);
                _ = Task.Run(() => ServeAsync(client));
            }
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException) { }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using var _ = client;
        try
        {
            Stream stream = client.GetStream();
            if (_certificate is not null)
            {
                var ssl = new SslStream(stream);
                await ssl.AuthenticateAsServerAsync(_certificate);
                stream = ssl;
            }
            var reader = new StreamReader(stream, Encoding.ASCII);
            var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 fake-smtp ready");
            string from = "";
            var rcpt = new List<string>();
            var authed = !RequireAuth;
            while (await reader.ReadLineAsync() is { } line)
            {
                Commands.Enqueue(line.StartsWith("AUTH ", StringComparison.OrdinalIgnoreCase) ? "AUTH <redacted>" : line);
                var upper = line.ToUpperInvariant();
                if (upper.StartsWith("EHLO", StringComparison.Ordinal) || upper.StartsWith("HELO", StringComparison.Ordinal))
                {
                    await writer.WriteLineAsync("250-fake-smtp");
                    await writer.WriteLineAsync("250-AUTH PLAIN");
                    await writer.WriteLineAsync("250 8BITMIME");
                }
                else if (upper.StartsWith("AUTH PLAIN", StringComparison.Ordinal))
                {
                    var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    var blob = parts.Length > 2 ? parts[2] : null;
                    if (blob is null) { await writer.WriteLineAsync("334 "); blob = await reader.ReadLineAsync(); }
                    var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(blob ?? "")).Split('\0');
                    authed = decoded.Length == 3 && decoded[1] == User && decoded[2] == Password;
                    await writer.WriteLineAsync(authed ? "235 2.7.0 accepted" : "535 5.7.8 authentication failed");
                }
                else if (upper.StartsWith("MAIL FROM:", StringComparison.Ordinal))
                {
                    if (!authed) { await writer.WriteLineAsync("530 5.7.0 authentication required"); continue; }
                    from = ExtractAddress(line);
                    rcpt = [];
                    await writer.WriteLineAsync("250 ok");
                }
                else if (upper.StartsWith("RCPT TO:", StringComparison.Ordinal)) { rcpt.Add(ExtractAddress(line)); await writer.WriteLineAsync("250 ok"); }
                else if (upper == "DATA")
                {
                    await writer.WriteLineAsync("354 go ahead");
                    var data = new StringBuilder();
                    while (await reader.ReadLineAsync() is { } l)
                    {
                        if (l == ".") break;
                        data.Append(l.StartsWith("..", StringComparison.Ordinal) ? l[1..] : l).Append("\r\n");
                    }
                    Messages.Enqueue(new Received(from, rcpt.ToList(), data.ToString()));
                    await writer.WriteLineAsync("250 2.0.0 queued");
                }
                else if (upper == "QUIT") { await writer.WriteLineAsync("221 bye"); break; }
                else if (upper == "RSET" || upper == "NOOP") await writer.WriteLineAsync("250 ok");
                else await writer.WriteLineAsync("502 not implemented");
            }
        }
        catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException or ObjectDisposedException or FormatException or SocketException) { }
    }

    private static string ExtractAddress(string line)
    {
        var start = line.IndexOf('<', StringComparison.Ordinal);
        var end = line.IndexOf('>', StringComparison.Ordinal);
        return start >= 0 && end > start ? line[(start + 1)..end] : "";
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        try { await _loop; } catch (Exception) { }
        _certificate?.Dispose();
    }
}

/// <summary>The SMTP connector (ADR 029) against a local fake server: who may be written to, what the agent cannot control, and transport safety.</summary>
public class SmtpConnectorTests
{
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Conn = "mail";

    private static async Task<TestBroker> ArrangeAsync(FakeSmtp smtp, bool allowAll = false, string security = "none", bool password = true, string[]? allow = null, string[]? deny = null, int maxRecipients = 10, int maxPerHour = 20, string? host = null, int? port = null)
    {
        var b = new TestBroker(o => o.DenialsPerMinute = 1000);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new
        {
            id = Conn, type = "smtp", name = "Mail",
            config = new { host = host ?? "127.0.0.1", port = port ?? smtp.Port, security, username = FakeSmtp.User, from = "Agent@Example.test", fromName = "PirateBrig Agent", allowRecipients = allow ?? ["*@example.test", "boss@other.test"], denyRecipients = deny ?? ["ceo@example.test"], maxRecipients, maxPerHour, timeoutSeconds = 10 },
            secretBase64 = password ? Convert.ToBase64String(Encoding.UTF8.GetBytes(FakeSmtp.Password)) : null,
        });
        Assert.True(created.Ok, created.Error?.Code);
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = Conn, enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Conn, operation = "*", mode = "allow", allowAll, hours = (double?)null })).Ok);
        return b;
    }

    private static async Task<(string? Code, JsonElement? Data)> Run(TestBroker b, object args)
    {
        var r = await b.CallAsync("smtp_send", JsonSerializer.Serialize(args, StrictJson.Output));
        return r.Ok ? (null, r.Result!.Value.GetProperty("data")) : (r.Error!.Code, null);
    }

    private static object Mail(string[] to, string subject = "Hello", string body = "Body text", string[]? cc = null, string[]? bcc = null) => new { connection = Conn, to, cc, bcc, subject, body };

    [Fact]
    public async Task Mail_to_allowed_recipients_goes_out_with_the_fixed_sender_after_authenticating()
    {
        await using var smtp = new FakeSmtp(requireAuth: true);
        await using var b = await ArrangeAsync(smtp, allowAll: false);
        // A send is high risk, so an allow grant is enough only because every recipient is on the allow list.
        var (code, data) = await Run(b, Mail(["alice@example.test", "boss@other.test"], "Weekly report", "Numbers attached below.", cc: ["bob@example.test"], bcc: ["audit@example.test"]));
        Assert.Null(code);
        Assert.Equal("done", data!.Value.GetProperty("status").GetString());
        Assert.Equal(4, data.Value.GetProperty("result").GetProperty("recipients").GetInt32());
        var m = Assert.Single(smtp.Messages);
        Assert.Equal("agent@example.test", m.MailFrom);
        Assert.Equal(["alice@example.test", "audit@example.test", "bob@example.test", "boss@other.test"], m.RcptTo.Order(StringComparer.Ordinal));
        Assert.Contains("From: PirateBrig Agent <agent@example.test>", m.Data);
        Assert.Contains("Subject: Weekly report", m.Data);
        Assert.Contains("Numbers attached below.", m.Data);
        Assert.Contains("Cc: bob@example.test", m.Data);
        // The blind copy reached the server as a recipient but is not named in the message.
        Assert.DoesNotContain("audit@example.test", m.Data);
        Assert.DoesNotContain("Bcc:", m.Data);
        Assert.Contains(smtp.Commands, c => c == "AUTH <redacted>");
        // Neither the result nor the audit trail holds the password.
        Assert.DoesNotContain(FakeSmtp.Password, data.Value.GetRawText());
        Assert.DoesNotContain(b.AuditRows(), r => r.Record.Summary.Contains(FakeSmtp.Password, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Other_recipients_wait_for_a_human_and_denied_recipients_are_refused_even_with_allow_all()
    {
        await using var smtp = new FakeSmtp();
        await using var b = await ArrangeAsync(smtp, allowAll: false);
        // One recipient outside the allow list is enough to ask.
        var (code, data) = await Run(b, Mail(["alice@example.test", "stranger@elsewhere.test"]));
        Assert.Null(code);
        Assert.Equal("approval_required", data!.Value.GetProperty("status").GetString());
        Assert.Contains("stranger@elsewhere.test", data.Value.GetProperty("summary").GetString());
        Assert.Empty(smtp.Messages);
        // The wildcard is for the exact domain, not a suffix.
        Assert.Equal("approval_required", (await Run(b, Mail(["x@evil-example.test"]))).Data!.Value.GetProperty("status").GetString());
        Assert.Equal("approval_required", (await Run(b, Mail(["x@sub.example.test"]))).Data!.Value.GetProperty("status").GetString());
        Assert.Empty(smtp.Messages);

        await using var all = await ArrangeAsync(smtp, allowAll: true);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, Mail(["ceo@example.test"]))).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, Mail(["alice@example.test"], bcc: ["CEO@Example.test"]))).Code);
        Assert.Empty(smtp.Messages);
        // Allow-all does let an unlisted recipient through.
        Assert.Equal("done", (await Run(all, Mail(["stranger@elsewhere.test"]))).Data!.Value.GetProperty("status").GetString());
        Assert.Single(smtp.Messages);
    }

    [Fact]
    public async Task Nothing_the_agent_sends_can_add_a_header_a_recipient_or_a_second_message()
    {
        await using var smtp = new FakeSmtp();
        await using var b = await ArrangeAsync(smtp, allowAll: true);
        string[] badRecipients = ["a@example.test\r\nBcc: evil@evil.test", "a@example.test\nRCPT TO:<evil@evil.test>", "<a@example.test>", "Alice <a@example.test>", "a@example.test, b@example.test", "a b@example.test", "a@@example.test", "@example.test", "a@example", "\"a\"@example.test", "a@example.test>", "a@example.test\n", new string('a', 70) + "@example.test", "é@example.test", ""];
        foreach (var r in badRecipients)
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, Mail([r]))).Code);
        foreach (var s in new[] { "Hi\r\nBcc: evil@evil.test", "Hi\nX-Injected: yes", "tab\tis fine?" , "", "   ", new string('s', GetMax()) })
        {
            var (code, _) = await Run(b, Mail(["a@example.test"], subject: s));
            // A tab is a control character here too: a subject is one plain line.
            Assert.Equal(ErrorCodes.InvalidArgument, code);
        }
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, Mail(["a@example.test"], body: ""))).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, Mail(["a@example.test"], body: "a\u0000b"))).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, Mail(["a@example.test"], body: new string('b', SmtpConnector.MaxBodyChars + 1)))).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, new { connection = Conn, to = Array.Empty<string>(), subject = "x", body = "y" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, new { connection = Conn, to = new[] { "a@example.test" }, subject = "x", body = "y", from = "evil@evil.test" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, new { connection = Conn, to = new[] { "a@example.test" }, subject = "x", body = "y", headers = new { X = "1" } })).Code);
        Assert.Empty(smtp.Messages);

        // A body that imitates the end of the message and the next command is just text: one message, one transaction.
        var body = "line one\r\n.\r\nMAIL FROM:<evil@evil.test>\r\nRCPT TO:<victim@evil.test>\r\nDATA\r\nsmuggled\r\n.\r\nQUIT\r\n";
        Assert.Equal("done", (await Run(b, Mail(["a@example.test"], body: body))).Data!.Value.GetProperty("status").GetString());
        var m = Assert.Single(smtp.Messages);
        Assert.Equal(["a@example.test"], m.RcptTo);
        Assert.Equal("agent@example.test", m.MailFrom);
        Assert.Single(smtp.Commands, c => c.StartsWith("MAIL FROM:", StringComparison.OrdinalIgnoreCase));
        Assert.Single(smtp.Commands, c => c == "DATA");
        Assert.DoesNotContain(smtp.Commands, c => c.Contains("evil.test", StringComparison.Ordinal));
        Assert.Contains("MAIL FROM:<evil@evil.test>", m.Data);
        static int GetMax() => SmtpConnector.MaxSubjectChars + 1;
    }

    [Fact]
    public async Task Recipient_count_and_hourly_rate_are_limited_and_the_limit_cannot_be_approved_away()
    {
        await using var smtp = new FakeSmtp();
        await using var b = await ArrangeAsync(smtp, allowAll: true, maxRecipients: 3, maxPerHour: 2);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, Mail(["a@example.test", "b@example.test"], cc: ["c@example.test"], bcc: ["d@example.test"]))).Code);
        Assert.Equal("done", (await Run(b, Mail(["a@example.test", "b@example.test"], cc: ["c@example.test"]))).Data!.Value.GetProperty("status").GetString());
        Assert.Equal("done", (await Run(b, Mail(["a@example.test"], subject: "second"))).Data!.Value.GetProperty("status").GetString());
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, Mail(["a@example.test"], subject: "third"))).Code);
        Assert.Equal(2, smtp.Messages.Count);
        // An hour later the count has emptied.
        b.Clock.Advance(TimeSpan.FromMinutes(61));
        Assert.Equal("done", (await Run(b, Mail(["a@example.test"], subject: "later"))).Data!.Value.GetProperty("status").GetString());
        Assert.Equal(3, smtp.Messages.Count);
    }

    [Fact]
    public async Task A_wrong_password_a_closed_port_and_a_server_without_starttls_all_fail_without_sending()
    {
        await using var smtp = new FakeSmtp(requireAuth: true);
        // The server wants a password and the connection has none (or a wrong one).
        await using (var b = await ArrangeAsync(smtp, allowAll: true, password: false))
            Assert.Equal(ErrorCodes.TargetUnavailable, (await Run(b, Mail(["a@example.test"]))).Code);
        await using (var b = new TestBroker(o => o.DenialsPerMinute = 1000))
        {
            b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
            Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = Conn, type = "smtp", name = "Mail", config = new { host = "127.0.0.1", port = smtp.Port, security = "none", username = FakeSmtp.User, from = "agent@example.test", allowRecipients = new[] { "*@example.test" } }, secretBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("wrong-password")) })).Ok);
            Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = Conn, enabled = true })).Ok);
            Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Conn, operation = "*", mode = "allow", allowAll = true, hours = (double?)null })).Ok);
            Assert.Equal(ErrorCodes.CredentialUnavailable, (await Run(b, Mail(["a@example.test"]))).Code);
        }
        Assert.Empty(smtp.Messages);

        // Nothing is listening.
        var closed = new TcpListener(IPAddress.Loopback, 0);
        closed.Start();
        var closedPort = ((IPEndPoint)closed.LocalEndpoint).Port;
        closed.Stop();
        await using (var b = await ArrangeAsync(smtp, allowAll: true, port: closedPort))
            Assert.Equal(ErrorCodes.TargetUnavailable, (await Run(b, Mail(["a@example.test"]))).Code);

        // STARTTLS is required, not preferred: a server that does not offer it gets neither the password nor the mail.
        await using var plain = new FakeSmtp(requireAuth: true);
        await using (var b = await ArrangeAsync(plain, allowAll: true, security: "starttls"))
            Assert.NotNull((await Run(b, Mail(["a@example.test"]))).Code);
        Assert.Empty(plain.Messages);
        Assert.DoesNotContain(plain.Commands, c => c.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase) || c.StartsWith("MAIL", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_server_certificate_that_is_not_trusted_is_refused_before_any_credential_or_mail_is_sent()
    {
        await using var tls = new FakeSmtp(tls: true, requireAuth: true);
        await using var b = await ArrangeAsync(tls, allowAll: true, security: "tls", host: "localhost");
        Assert.Equal(ErrorCodes.TrustFailure, (await Run(b, Mail(["a@example.test"]))).Code);
        Assert.Empty(tls.Messages);
        Assert.DoesNotContain(tls.Commands, c => c.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task The_test_button_reports_reachability_and_authentication_without_sending()
    {
        await using var smtp = new FakeSmtp(requireAuth: true);
        await using var b = await ArrangeAsync(smtp, allowAll: false);
        var r = await b.AdminCallAsync("admin.connections.test", new { id = Conn });
        Assert.True(r.Ok, r.Error?.Code);
        var text = r.Result!.Value.GetRawText();
        Assert.Contains("\"authenticated\":true", text);
        Assert.Contains("\"encrypted\":false", text);
        Assert.Empty(smtp.Messages);
        Assert.DoesNotContain(FakeSmtp.Password, text);
    }

    [Fact]
    public async Task Bad_configurations_are_rejected_and_plain_text_is_only_for_this_machine()
    {
        await using var b = new TestBroker();
        async Task<IpcResponse> Create(object config) => await b.AdminCallAsync("admin.connections.create", new { id = "bad", type = "smtp", name = "Bad", config });
        object Ok_(Func<dynamic, object>? _ = null) => new { host = "smtp.example.test", port = 587, security = "starttls", from = "agent@example.test" };
        foreach (var config in new object[]
        {
            new { host = "smtp.example.test", security = "none", from = "agent@example.test" }, new { host = "192.0.2.10", security = "none", from = "agent@example.test" }, new { host = "10.0.0.5", security = "none", from = "agent@example.test" },
            new { host = "smtp.example.test", security = "ssl3", from = "agent@example.test" }, new { host = "smtp.example.test", from = "not-an-address" }, new { host = "smtp.example.test" },
            new { host = "bad host", from = "agent@example.test" }, new { host = "-smtp.example.test", from = "agent@example.test" }, new { host = "smtp.example.test", port = 0, from = "agent@example.test" },
            new { host = "smtp.example.test", from = "agent@example.test", fromName = "A <b>" }, new { host = "smtp.example.test", from = "agent@example.test", allowRecipients = new[] { "*" } },
            new { host = "smtp.example.test", from = "agent@example.test", allowRecipients = new[] { "*@*.test" } }, new { host = "smtp.example.test", from = "agent@example.test", denyRecipients = new[] { "Name <a@b.test>" } },
            new { host = "smtp.example.test", from = "agent@example.test", maxRecipients = 0 }, new { host = "smtp.example.test", from = "agent@example.test", maxPerHour = 5000 }, new { host = "smtp.example.test", from = "agent@example.test", surprise = 1 },
        })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Create(config)).Error?.Code);
        Assert.True((await Create(Ok_())).Ok);
        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "local", type = "smtp", name = "Local", config = new { host = "localhost", port = 1025, security = "none", from = "agent@example.test" } })).Ok);
        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "local2", type = "smtp", name = "Local2", config = new { host = "127.0.0.1", port = 1025, security = "none", from = "agent@example.test" } })).Ok);
    }

    [Fact]
    public void Remembering_a_send_allows_exactly_those_addresses_and_never_a_denied_one()
    {
        var c = new SmtpConnector();
        var config = c.NormalizeConfig(JsonSerializer.SerializeToElement(new { host = "smtp.example.test", from = "agent@example.test", allowRecipients = new[] { "*@example.test" }, denyRecipients = new[] { "ceo@example.test" } }));
        var remembered = c.Remember(config, "send", JsonSerializer.SerializeToElement(new { to = new[] { "Pat@Elsewhere.test" }, subject = "x", body = "y" }));
        Assert.Equal(["*@example.test", "pat@elsewhere.test"], remembered.GetProperty("allowRecipients").EnumerateArray().Select(e => e.GetString()).Order(StringComparer.Ordinal).Reverse().Reverse());
        Assert.Throws<ToolException>(() => c.Remember(config, "send", JsonSerializer.SerializeToElement(new { to = new[] { "ceo@example.test" }, subject = "x", body = "y" })));
        Assert.Throws<ToolException>(() => c.Remember(config, "send", JsonSerializer.SerializeToElement(new { to = new[] { "not an address" }, subject = "x", body = "y" })));
    }
}
