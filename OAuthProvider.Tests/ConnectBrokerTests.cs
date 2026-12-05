using Xunit;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;
using OAuthProviderV2.Services.Connect;

namespace OAuthProvider.Tests;

// ── test infrastructure ───────────────────────────────────────────────────────

/// <summary>Stands in for Google/Slack/etc. Records every upstream request.</summary>
public sealed class FakeUpstream : HttpMessageHandler
{
    public Func<HttpRequestMessage, string, HttpResponseMessage> Respond { get; set; } =
        (_, _) => new HttpResponseMessage(HttpStatusCode.InternalServerError);
    public ConcurrentQueue<(string Url, string Body)> Calls { get; } = new();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
    {
        var body = req.Content == null ? "" : await req.Content.ReadAsStringAsync(ct);
        Calls.Enqueue((req.RequestUri!.ToString(), body));
        return Respond(req, body);
    }

    public static HttpResponseMessage Json(HttpStatusCode code, object o) =>
        new(code) { Content = new StringContent(JsonSerializer.Serialize(o), Encoding.UTF8, "application/json") };
}

public sealed class CapturingLoggerProvider : ILoggerProvider
{
    public ConcurrentQueue<string> Lines { get; } = new();
    public ILogger CreateLogger(string categoryName) => new L(this, categoryName);
    public void Dispose() { }
    private sealed class L(CapturingLoggerProvider p, string cat) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? ex, Func<TState, Exception?, string> f)
            => p.Lines.Enqueue($"{cat}: {f(state, ex)} {ex}");
    }
}

public sealed class BrokerFactory : WebApplicationFactory<Program>
{
    public FakeUpstream Upstream { get; } = new();
    public CapturingLoggerProvider Logs { get; } = new();
    private readonly string _db = Path.Combine(Path.GetTempPath(), $"broker-test-{Guid.NewGuid():N}.db");

    public BrokerFactory()
    {
        Environment.SetEnvironmentVariable("ConnectionStrings__DefaultConnection", $"Data Source={_db}");
        Environment.SetEnvironmentVariable("Connect__RequireHttps", "false");
        Environment.SetEnvironmentVariable("Connect__DataKey", Convert.ToBase64String(new byte[32].Select((_, i) => (byte)(i + 1)).ToArray()));
        Environment.SetEnvironmentVariable("Jwt__Issuer", "https://console.test");
        // Platform Google app for "Continue with Google": fake values, the handler only builds the redirect in tests.
        Environment.SetEnvironmentVariable("GoogleLogin__ClientId", "test-google-id.apps.googleusercontent.com");
        Environment.SetEnvironmentVariable("GoogleLogin__ClientSecret", "test-google-secret");
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureLogging(l => { l.ClearProviders(); l.AddProvider(Logs); });
        builder.ConfigureServices(s =>
            s.AddHttpClient(ConnectService.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => Upstream));
    }

    public async Task<T> WithDb<T>(Func<ApplicationDbContext, ConnectCrypto, Task<T>> f)
    {
        using var scope = Services.CreateScope();
        return await f(scope.ServiceProvider.GetRequiredService<ApplicationDbContext>(),
                       scope.ServiceProvider.GetRequiredService<ConnectCrypto>());
    }

    public Task SeedGroup(string group, string clientId, string? secret, bool enabled = true, int orgId = 0) =>
        WithDb(async (db, crypto) =>
        {
            var rec = await db.ConnectGroupSettings.FindAsync(orgId, group);
            if (rec == null) { rec = new ConnectGroupSetting { OrganizationId = orgId, Group = group }; db.ConnectGroupSettings.Add(rec); }
            rec.ClientId = clientId; rec.Enabled = enabled;
            rec.EncryptedSecret = secret == null ? null : crypto.Encrypt(secret, ConnectService.SecretContext(orgId, group));
            await db.SaveChangesAsync();
            return 0;
        });

    public Task ResetBroker() => WithDb(async (db, _) =>
    {
        ConnectRateLimiter.Reset();
        Upstream.Calls.Clear();
        await db.ConnectGroupSettings.ExecuteDeleteAsync();
        await db.ConnectCustomProviders.ExecuteDeleteAsync();
        await db.ConnectStates.ExecuteDeleteAsync();
        await db.ConnectHandoffs.ExecuteDeleteAsync();
        await db.ConnectEvents.ExecuteDeleteAsync();
        return 0;
    });

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        try { File.Delete(_db); } catch { /* best effort */ }
    }
}

// ── tests (one class: they share static rate-limiter state) ───────────────────

[CollectionDefinition("app")]
public class AppCollection : ICollectionFixture<BrokerFactory> { }

[Collection("app")]
public class ConnectBrokerTests : IAsyncLifetime
{
    private const string Ret = "http://127.0.0.1:5173/api/oauth/broker/return";
    private const string GSecret = "g-client-secret-XYZ";
    private const string AccessTok = "ya29.ACCESS-TOKEN-1";
    private const string RefreshTok = "1//REFRESH-TOKEN-1";
    private const string AuthCode = "4/0AUTH-CODE-1";

    private readonly BrokerFactory _f;
    private readonly HttpClient _c;

    public ConnectBrokerTests(BrokerFactory f)
    {
        _f = f;
        _c = f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    public Task InitializeAsync() => _f.ResetBroker();
    public Task DisposeAsync() => Task.CompletedTask;

    private static string Challenge(string verifier) => ConnectService.ChallengeOf(verifier);

    private static string IdToken(string email)
    {
        string B(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return $"{B("{\"alg\":\"none\"}")}.{B($"{{\"email\":\"{email}\"}}")}.sig";
    }

    private void GoogleUpstreamOk() => _f.Upstream.Respond = (req, _) =>
        FakeUpstream.Json(HttpStatusCode.OK, new
        {
            access_token = AccessTok, refresh_token = RefreshTok, expires_in = 3599,
            scope = "openid email https://mail.google.com/", id_token = IdToken("a@example.com"),
        });

    /// <summary>Runs start + callback; returns (handoff, friendState, verifier, upstream-state).</summary>
    private async Task<(string handoff, string state, string verifier)> ConnectGoogle(string verifier = "verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    {
        await _f.SeedGroup("google", "gid", GSecret);
        GoogleUpstreamOk();
        var start = await _c.GetAsync($"/connect/v1/start/google?challenge={Challenge(verifier)}&return={Uri.EscapeDataString(Ret)}&state=friend-state-1");
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var loc = start.Headers.Location!;
        var q = System.Web.HttpUtility.ParseQueryString(loc.Query);
        var cb = await _c.GetAsync($"/connect/callback/google?code={Uri.EscapeDataString(AuthCode)}&state={Uri.EscapeDataString(q["state"]!)}");
        Assert.Equal(HttpStatusCode.Redirect, cb.StatusCode);
        var back = cb.Headers.Location!;
        Assert.StartsWith(Ret + "?", back.ToString());
        var bq = System.Web.HttpUtility.ParseQueryString(back.Query);
        Assert.Equal("friend-state-1", bq["state"]);
        return (bq["handoff"]!, bq["state"]!, verifier);
    }

    private Task<HttpResponseMessage> Claim(string handoff, string verifier) =>
        _c.PostAsJsonAsync("/connect/v1/claim", new { handoff, verifier });

    // 1 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Providers_lists_only_configured_and_never_a_secret()
    {
        await _f.SeedGroup("google", "gid", GSecret);
        await _f.SeedGroup("github", "gh-public-id", null);
        await _f.SeedGroup("slack", "sid", "slack-secret", enabled: false);

        var res = await _c.GetAsync("/connect/v1/providers");
        var text = await res.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.DoesNotContain(GSecret, text);
        Assert.DoesNotContain("slack-secret", text);
        Assert.DoesNotContain("secret", text, StringComparison.OrdinalIgnoreCase);

        var arr = JsonDocument.Parse(text).RootElement.EnumerateArray().ToList();
        var ids = arr.Select(e => e.GetProperty("id").GetString()).ToList();
        Assert.Contains("google", ids); Assert.Contains("google-calendar", ids); Assert.Contains("github", ids);
        Assert.DoesNotContain("spotify", ids);                                  // nothing saved
        var google = arr.Single(e => e.GetProperty("id").GetString() == "google");
        Assert.True(google.GetProperty("ready").GetBoolean());
        Assert.False(google.TryGetProperty("clientId", out _));                 // relay: no clientId
        var gh = arr.Single(e => e.GetProperty("id").GetString() == "github");
        Assert.Equal("device", gh.GetProperty("kind").GetString());
        Assert.Equal("gh-public-id", gh.GetProperty("clientId").GetString());
        var slack = arr.Single(e => e.GetProperty("id").GetString() == "slack");
        Assert.False(slack.GetProperty("ready").GetBoolean());                  // switched off
    }

    // 2 ───────────────────────────────────────────────────────────────────────
    [Theory]
    [InlineData("http://evil.example/api/oauth/broker/return")]
    [InlineData("http://127.0.0.1:80/api/oauth/broker/return")]
    [InlineData("http://127.0.0.1:5173/api/oauth/broker/other")]
    [InlineData("http://127.0.0.1:5173/api/oauth/broker/return?x=1")]
    [InlineData("http://127.0.0.1:500/api/oauth/broker/return")]
    [InlineData("http://user@127.0.0.1:5173/api/oauth/broker/return")]
    [InlineData("https://app.example/wrong/path")]
    [InlineData("javascript:alert(1)")]
    public async Task Start_rejects_bad_return_without_redirect(string badReturn)
    {
        await _f.SeedGroup("google", "gid", GSecret);
        var res = await _c.GetAsync($"/connect/v1/start/google?challenge={Challenge("v")}&return={Uri.EscapeDataString(badReturn)}&state=s");
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Null(res.Headers.Location);
    }

    [Theory]
    [InlineData("https://friend.example.com/api/oauth/broker/return", true)]
    [InlineData("http://localhost:3000/api/oauth/broker/return", true)]
    [InlineData("http://127.0.0.1:65535/api/oauth/broker/return", true)]
    [InlineData("http://127.0.0.1:65536/api/oauth/broker/return", false)]
    [InlineData("http://example.com:3000/api/oauth/broker/return", false)]
    public void Return_allowlist(string url, bool ok) => Assert.Equal(ok, ConnectService.IsAllowedReturn(url));

    // 3 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Google_round_trip_then_claim_once()
    {
        await _f.SeedGroup("google", "gid", GSecret);
        GoogleUpstreamOk();
        var verifier = "verifier-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        var start = await _c.GetAsync($"/connect/v1/start/google?challenge={Challenge(verifier)}&return={Uri.EscapeDataString(Ret)}&state=st");
        var loc = start.Headers.Location!;
        Assert.Equal("accounts.google.com", loc.Host);
        var q = System.Web.HttpUtility.ParseQueryString(loc.Query);
        Assert.Equal("gid", q["client_id"]);
        Assert.Equal("https://console.test/connect/callback/google", q["redirect_uri"]);
        Assert.Equal("code", q["response_type"]);
        Assert.Equal("S256", q["code_challenge_method"]);
        Assert.Equal("openid email https://mail.google.com/", q["scope"]);
        Assert.Equal("offline", q["access_type"]);
        Assert.NotEqual(Challenge(verifier), q["code_challenge"]);               // broker's own PKCE pair

        var cb = await _c.GetAsync($"/connect/callback/google?code={Uri.EscapeDataString(AuthCode)}&state={Uri.EscapeDataString(q["state"]!)}");
        var bq = System.Web.HttpUtility.ParseQueryString(cb.Headers.Location!.Query);
        var handoff = bq["handoff"]!;

        // upstream exchange used the secret and the broker's verifier
        var call = _f.Upstream.Calls.Single();
        Assert.Contains("client_secret=" + Uri.EscapeDataString(GSecret), call.Body);
        Assert.Contains("code_verifier=", call.Body);
        Assert.Contains("redirect_uri=" + Uri.EscapeDataString("https://console.test/connect/callback/google"), call.Body);

        var claim = await Claim(handoff, verifier);
        Assert.Equal(HttpStatusCode.OK, claim.StatusCode);
        var j = JsonDocument.Parse(await claim.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal(AccessTok, j.GetProperty("accessToken").GetString());
        Assert.Equal(RefreshTok, j.GetProperty("refreshToken").GetString());
        Assert.Equal(3599, j.GetProperty("expiresIn").GetInt32());
        Assert.Equal("a@example.com", j.GetProperty("account").GetString());

        var second = await Claim(handoff, verifier);
        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        Assert.Equal("{\"error\":\"invalid_handoff\"}", await second.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Wrong_verifier_gets_the_same_400_and_burns_the_handoff()
    {
        var (handoff, _, verifier) = await ConnectGoogle();
        var bad = await Claim(handoff, "not-the-verifier");
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Equal("{\"error\":\"invalid_handoff\"}", await bad.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await Claim(handoff, verifier)).StatusCode);   // burned
        var unknown = await Claim("does-not-exist", verifier);
        Assert.Equal("{\"error\":\"invalid_handoff\"}", await unknown.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Callback_state_is_single_use_and_refusal_redirects_with_error()
    {
        await _f.SeedGroup("google", "gid", GSecret);
        GoogleUpstreamOk();
        var start = await _c.GetAsync($"/connect/v1/start/google?challenge={Challenge("v")}&return={Uri.EscapeDataString(Ret)}&state=st");
        var st = System.Web.HttpUtility.ParseQueryString(start.Headers.Location!.Query)["state"]!;
        var denied = await _c.GetAsync($"/connect/callback/google?error=access_denied&state={Uri.EscapeDataString(st)}");
        Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
        Assert.Equal($"{Ret}?error=access_denied&state=st", denied.Headers.Location!.ToString());
        var replay = await _c.GetAsync($"/connect/callback/google?code=x&state={Uri.EscapeDataString(st)}");
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        Assert.Null(replay.Headers.Location);
    }

    // 4 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Expired_handoff_cannot_be_claimed()
    {
        var (handoff, _, verifier) = await ConnectGoogle();
        await _f.WithDb(async (db, _) =>
        {
            await db.ConnectHandoffs.ExecuteUpdateAsync(s => s.SetProperty(h => h.ExpiresAt, DateTime.UtcNow.AddSeconds(-1)));
            return 0;
        });
        Assert.Equal(HttpStatusCode.BadRequest, (await Claim(handoff, verifier)).StatusCode);
    }

    [Fact]
    public async Task Handoff_lifetime_is_at_most_120_seconds()
    {
        await ConnectGoogle();
        var exp = await _f.WithDb(async (db, _) => (await db.ConnectHandoffs.AsNoTracking().SingleAsync()).ExpiresAt);
        Assert.InRange((exp - DateTime.UtcNow).TotalSeconds, 100, 121);
    }

    // 5 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Refresh_revoked_token_is_invalid_grant_and_unreachable_is_502()
    {
        await _f.SeedGroup("google", "gid", GSecret);
        _f.Upstream.Respond = (_, _) => FakeUpstream.Json(HttpStatusCode.BadRequest, new { error = "invalid_grant" });
        var r = await _c.PostAsJsonAsync("/connect/v1/refresh", new { provider = "google", refreshToken = "r" });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Equal("{\"error\":\"invalid_grant\"}", await r.Content.ReadAsStringAsync());

        _f.Upstream.Respond = (_, _) => throw new HttpRequestException("boom https://oauth2.googleapis.com/token?x=secret");
        var u = await _c.PostAsJsonAsync("/connect/v1/refresh", new { provider = "google", refreshToken = "r" });
        Assert.Equal(HttpStatusCode.BadGateway, u.StatusCode);
        Assert.Equal("{\"error\":\"upstream\"}", await u.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Refresh_success_returns_new_access_token()
    {
        await _f.SeedGroup("google", "gid", GSecret);
        _f.Upstream.Respond = (_, body) =>
        {
            Assert.Contains("grant_type=refresh_token", body);
            return FakeUpstream.Json(HttpStatusCode.OK, new { access_token = "new-at", expires_in = 3600 });
        };
        var r = await _c.PostAsJsonAsync("/connect/v1/refresh", new { provider = "google", refreshToken = "r" });
        var j = JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("new-at", j.GetProperty("accessToken").GetString());
        Assert.False(j.TryGetProperty("refreshToken", out _));
        Assert.Equal(3600, j.GetProperty("expiresIn").GetInt32());
    }

    [Fact]
    public async Task Revoke_always_204()
    {
        await _f.SeedGroup("google", "gid", GSecret);
        _f.Upstream.Respond = (_, _) => throw new HttpRequestException();
        Assert.Equal(HttpStatusCode.NoContent, (await _c.PostAsJsonAsync("/connect/v1/revoke", new { provider = "google", token = "t" })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await _c.PostAsJsonAsync("/connect/v1/revoke", new { provider = "nope", token = "t" })).StatusCode);
    }

    // 6 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public void Slack_token_is_taken_from_authed_user()
    {
        var slack = ConnectCatalog.Find("slack")!;
        var json = JsonDocument.Parse("""
            {"ok":true,"access_token":"xoxb-bot","team":{"name":"Acme"},
             "authed_user":{"id":"U1","access_token":"xoxp-user","scope":"channels:read,chat:write"}}
            """).RootElement;
        var n = ConnectService.Normalize(slack, json)!;
        Assert.Equal("xoxp-user", n.AccessToken);
        Assert.Equal(new[] { "channels:read", "chat:write" }, n.Scopes);
        Assert.Equal("Acme", n.Account);
        Assert.Null(n.ExpiresIn);
        Assert.Null(ConnectService.Normalize(slack, JsonDocument.Parse("""{"ok":false,"error":"invalid_code"}""").RootElement));
    }

    [Fact]
    public void No_expires_in_is_omitted_and_scopes_default_to_configured()
    {
        var sp = ConnectCatalog.Find("spotify")!;
        var n = ConnectService.Normalize(sp, JsonDocument.Parse("""{"access_token":"a"}""").RootElement)!;
        Assert.Null(n.ExpiresIn);
        Assert.Null(n.RefreshToken);
        Assert.Contains("streaming", n.Scopes);
        var json = JsonSerializer.Serialize(n, ConnectService.Json);
        Assert.DoesNotContain("expiresIn", json);
    }

    [Fact]
    public async Task Slack_start_uses_user_scope_comma_separated()
    {
        await _f.SeedGroup("slack", "sid", "ss");
        var res = await _c.GetAsync($"/connect/v1/start/slack?challenge={Challenge("v")}&return={Uri.EscapeDataString(Ret)}&state=s");
        var q = System.Web.HttpUtility.ParseQueryString(res.Headers.Location!.Query);
        Assert.Equal("channels:read,channels:history,chat:write,users:read,search:read", q["user_scope"]);
        Assert.Null(q["scope"]);
    }

    [Fact]
    public async Task Github_is_device_only_and_has_no_relay()
    {
        await _f.SeedGroup("github", "gh-id", null);
        var res = await _c.GetAsync($"/connect/v1/start/github?challenge={Challenge("v")}&return={Uri.EscapeDataString(Ret)}&state=s");
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
    }

    // 7 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task No_log_line_or_stored_row_contains_a_secret_token_code_or_verifier()
    {
        var verifier = "verifier-cccccccccccccccccccccccccccccccccccccccc";
        var (handoff, _, _) = await ConnectGoogle(verifier);
        await Claim(handoff, verifier);
        _f.Upstream.Respond = (_, _) => FakeUpstream.Json(HttpStatusCode.BadRequest, new { error = "invalid_grant" });
        await _c.PostAsJsonAsync("/connect/v1/refresh", new { provider = "google", refreshToken = RefreshTok });
        await _c.PostAsJsonAsync("/connect/v1/revoke", new { provider = "google", token = AccessTok });
        // an XSS-looking request on /connect must not leak its query into WAF rows either
        await _c.GetAsync($"/connect/callback/google?code={AuthCode}&state=%3Cscript%3Ealert(1)%3C/script%3E");

        var needles = new[] { GSecret, AccessTok, RefreshTok, AuthCode, verifier, handoff, "friend-state-1" };
        var haystack = string.Join("\n", _f.Logs.Lines);
        haystack += await _f.WithDb(async (db, _) =>
        {
            var sb = new StringBuilder();
            foreach (var e in await db.ConnectEvents.AsNoTracking().ToListAsync()) sb.AppendLine($"{e.Provider} {e.Outcome}");
            foreach (var a in await db.AuditLogs.AsNoTracking().ToListAsync()) sb.AppendLine($"{a.Details} {a.FailureReason} {a.ResourceName}");
            foreach (var w in await db.WafEvents.AsNoTracking().ToListAsync()) sb.AppendLine($"{w.QueryString} {w.MatchedPattern} {w.RequestPath}");
            foreach (var s in await db.ConnectGroupSettings.AsNoTracking().ToListAsync()) sb.AppendLine($"{s.EncryptedSecret}");
            return sb.ToString();
        });
        foreach (var n in needles) Assert.DoesNotContain(n, haystack);
    }

    [Fact]
    public void Crypto_round_trips_and_rejects_tampering_and_wrong_context()
    {
        var c = new ConnectCrypto(new byte[32].Select((_, i) => (byte)i).ToArray());
        var enc = c.Encrypt("hello", "ctx");
        Assert.DoesNotContain("hello", enc);
        Assert.Equal("hello", c.Decrypt(enc, "ctx"));
        Assert.Null(c.Decrypt(enc, "other"));
        var raw = Convert.FromBase64String(enc); raw[^1] ^= 1;
        Assert.Null(c.Decrypt(Convert.ToBase64String(raw), "ctx"));
    }

    // 8 ───────────────────────────────────────────────────────────────────────
    [Theory]
    [InlineData("GET", "/connect/v1/start/unknown?challenge=x", 20)]
    [InlineData("POST", "/connect/v1/claim", 20)]
    [InlineData("POST", "/connect/v1/refresh", 60)]
    [InlineData("GET", "/connect/v1/providers", 60)]
    public async Task Rate_limits_trip_at_the_stated_numbers(string method, string path, int limit)
    {
        ConnectRateLimiter.Reset();
        for (var i = 1; i <= limit; i++)
        {
            var ok = await Send(method, path);
            Assert.NotEqual(HttpStatusCode.TooManyRequests, ok.StatusCode);
        }
        var over = await Send(method, path);
        Assert.Equal(HttpStatusCode.TooManyRequests, over.StatusCode);
        Assert.True(over.Headers.Contains("Retry-After"));
    }

    private Task<HttpResponseMessage> Send(string method, string path) =>
        method == "GET" ? _c.GetAsync(path) : _c.PostAsJsonAsync(path, new { handoff = "x", verifier = "y", provider = "google", refreshToken = "r" });

    // body cap + no CORS ────────────────────────────────────────────────────────
    [Fact]
    public async Task Oversized_body_is_rejected_and_no_cors_headers_are_sent()
    {
        var big = new StringContent(JsonSerializer.Serialize(new { handoff = new string('a', 5000), verifier = "v" }), Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.BadRequest, (await _c.PostAsync("/connect/v1/claim", big)).StatusCode);

        var req = new HttpRequestMessage(HttpMethod.Get, "/connect/v1/providers");
        req.Headers.Add("Origin", "https://evil.example");
        var res = await _c.SendAsync(req);
        Assert.False(res.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.False(res.Headers.Contains("Set-Cookie"));
    }
}
