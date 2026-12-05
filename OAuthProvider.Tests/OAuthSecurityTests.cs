using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;
using OAuthProviderV2.Services;
using OAuthProviderV2.Services.Connect;
using Xunit;

namespace OAuthProvider.Tests;

/// <summary>PKCE enforcement, client authentication, DPoP (RFC 9449) and custom providers.</summary>
[Collection("app")]
public class OAuthSecurityTests : IAsyncLifetime
{
    private const string Redirect = "https://app.example.com/cb";
    private const string Secret = "s3cret-client-secret";
    private const string Issuer = "https://console.test";
    private static readonly string Verifier = new string('a', 43) + "-._~" + new string('B', 10);

    private readonly BrokerFactory _f;
    private readonly HttpClient _c;
    private string _clientId = "";
    private static int _ipSeq = 1000;

    public OAuthSecurityTests(BrokerFactory f)
    {
        _f = f;
        _c = f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    public async Task InitializeAsync() { await _f.ResetBroker(); ConnectCatalog.ReplaceCustom(Array.Empty<(int, ConnectProvider)>()); }
    public Task DisposeAsync() => Task.CompletedTask;

    // ── fixtures ─────────────────────────────────────────────────────────────
    private async Task<(OAuthClient client, ApplicationUser user)> SeedClient(bool requireDpop = false, string type = "confidential")
    {
        using var scope = _f.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var n = Guid.NewGuid().ToString("N")[..10];
        var org = new Organization { Name = "o" + n, Slug = "o" + n, AdminEmail = $"a{n}@x.test" };
        db.Organizations.Add(org);
        var user = new ApplicationUser { Id = Guid.NewGuid().ToString(), UserName = $"u{n}@x.test", NormalizedUserName = $"U{n}@X.TEST",
            Email = $"u{n}@x.test", NormalizedEmail = $"U{n}@X.TEST", FirstName = "T", LastName = "U", SecurityStamp = Guid.NewGuid().ToString() };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var project = new Project { OrganizationId = org.Id, Name = "p" };
        db.Projects.Add(project);
        await db.SaveChangesAsync();
        var client = new OAuthClient
        {
            ProjectId = project.Id, OrganizationId = org.Id, ClientId = "cl_" + n, Name = "c", ClientType = type, RequireDpop = requireDpop,
            ClientSecretHash = BCrypt.Net.BCrypt.HashPassword(Secret, 4),
        };
        db.OAuthClients.Add(client);
        await db.SaveChangesAsync();
        db.OAuthClientRedirectUris.Add(new OAuthClientRedirectUri { OAuthClientId = client.Id, Uri = Redirect });
        foreach (var g in new[] { "authorization_code", "refresh_token", "client_credentials" })
            db.OAuthClientGrantTypes.Add(new OAuthClientGrantType { OAuthClientId = client.Id, GrantType = g });
        db.OAuthClientScopes.Add(new OAuthClientScope { OAuthClientId = client.Id, Scope = "openid" });
        await db.SaveChangesAsync();
        _clientId = client.ClientId;
        return (client, user);
    }

    private async Task<string> NewCode(OAuthClient c, ApplicationUser u, string? challenge, string? method = "S256")
    {
        using var scope = _f.Services.CreateScope();
        var svc = scope.ServiceProvider.GetRequiredService<IOAuthService>();
        var code = await svc.CreateAuthorizationCodeAsync(c.Id, c.OrganizationId, u.Id, Redirect, "openid", challenge, method);
        return code.Code;
    }

    private static string Chal(string v) => ConnectService.ChallengeOf(v);

    private Task<HttpResponseMessage> PostToken(Dictionary<string, string> form, string? dpop = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/token") { Content = new FormUrlEncodedContent(form) };
        if (dpop != null) req.Headers.Add("DPoP", dpop);
        // the WAF rate-limits /token per IP (30/min): give every test request its own client address
        var n = Interlocked.Increment(ref _ipSeq);
        req.Headers.Add("X-Forwarded-For", $"10.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}");
        return _c.SendAsync(req);
    }

    private Dictionary<string, string> CodeForm(string code, string? verifier = null, string? secret = Secret)
    {
        var d = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = Redirect,
            ["client_id"] = _clientId, ["code_verifier"] = verifier ?? Verifier,
        };
        if (secret != null) d["client_secret"] = secret;
        return d;
    }

    private static async Task<JsonElement> Body(HttpResponseMessage r) => JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement;

    // ── DPoP proof builder (ES256 by default) ─────────────────────────────────
    private sealed class Key
    {
        public ECDsa Ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public string Jkt => Base64UrlEncoder.Encode(new JsonWebKey(JwkJson()).ComputeJwkThumbprint());
        public string JwkJson(bool priv = false)
        {
            var p = Ec.ExportParameters(priv);
            var d = priv ? $",\"d\":\"{Base64UrlEncoder.Encode(p.D)}\"" : "";
            return $"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{Base64UrlEncoder.Encode(p.Q.X)}\",\"y\":\"{Base64UrlEncoder.Encode(p.Q.Y)}\"{d}}}";
        }
    }

    private static string Proof(Key k, string method, string url, string? accessToken = null, long? iat = null,
        string? jti = null, string typ = "dpop+jwt", string alg = "ES256", bool privJwk = false)
    {
        var header = $"{{\"typ\":\"{typ}\",\"alg\":\"{alg}\",\"jwk\":{k.JwkJson(privJwk)}}}";
        var ath = accessToken == null ? "" : $",\"ath\":\"{Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)))}\"";
        var payload = $"{{\"jti\":\"{jti ?? Guid.NewGuid().ToString("N")}\",\"htm\":\"{method}\",\"htu\":\"{url}\",\"iat\":{iat ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds()}{ath}}}";
        var signing = Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(header)) + "." + Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(payload));
        var sig = alg == "none" ? "" : Base64UrlEncoder.Encode(k.Ec.SignData(Encoding.ASCII.GetBytes(signing), HashAlgorithmName.SHA256));
        return signing + "." + sig;
    }

    // ═════════════════════════════ PKCE ═════════════════════════════════════
    [Theory]
    [InlineData("", "")]                                   // no challenge at all
    [InlineData("&code_challenge=abc&code_challenge_method=S256", "")]   // malformed challenge
    public async Task Authorize_without_valid_pkce_redirects_with_invalid_request(string extra, string _)
    {
        var (c, _u) = await SeedClient();
        var res = await _c.GetAsync($"/authorize?response_type=code&client_id={c.ClientId}&redirect_uri={Uri.EscapeDataString(Redirect)}&state=st{extra}");
        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        var loc = res.Headers.Location!.ToString();
        Assert.StartsWith(Redirect, loc);
        Assert.Contains("error=invalid_request", loc);
        Assert.Contains("state=st", loc);
    }

    [Fact]
    public async Task Authorize_rejects_plain_method()
    {
        var (c, _u) = await SeedClient();
        var res = await _c.GetAsync($"/authorize?response_type=code&client_id={c.ClientId}&redirect_uri={Uri.EscapeDataString(Redirect)}&code_challenge={Chal(Verifier)}&code_challenge_method=plain");
        Assert.Contains("error=invalid_request", res.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Authorize_with_s256_continues_to_login()
    {
        var (c, _u) = await SeedClient();
        var res = await _c.GetAsync($"/authorize?response_type=code&client_id={c.ClientId}&redirect_uri={Uri.EscapeDataString(Redirect)}&code_challenge={Chal(Verifier)}&code_challenge_method=S256");
        Assert.StartsWith("/Account/Login", res.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Token_requires_valid_pkce_verifier()
    {
        var (c, u) = await SeedClient();
        var ok = await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier))));
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal("Bearer", (await Body(ok)).GetProperty("token_type").GetString());

        var wrong = await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier)), new string('z', 50)));
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        Assert.Equal("invalid_grant", (await Body(wrong)).GetProperty("error").GetString());

        var tooShort = await PostToken(CodeForm(await NewCode(c, u, Chal("short")), "short"));
        Assert.Equal(HttpStatusCode.BadRequest, tooShort.StatusCode);
    }

    [Fact]
    public async Task Codes_without_s256_challenge_never_exchange_even_if_issued_by_other_paths()
    {
        var (c, u) = await SeedClient();
        foreach (var (ch, m) in new (string?, string?)[] { (null, null), (Verifier, "plain") })
        {
            var r = await PostToken(CodeForm(await NewCode(c, u, ch, m)));
            Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        }
    }

    [Fact]
    public async Task Code_is_single_use()
    {
        var (c, u) = await SeedClient();
        var code = await NewCode(c, u, Chal(Verifier));
        Assert.Equal(HttpStatusCode.OK, (await PostToken(CodeForm(code))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostToken(CodeForm(code))).StatusCode);
    }

    // ═════════════════════ client authentication (fixes) ═════════════════════
    [Fact]
    public async Task Confidential_client_must_present_its_secret()
    {
        var (c, u) = await SeedClient();
        var none = await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier)), secret: null));
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);
        var bad = await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier)), secret: "nope"));
        Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
    }

    [Fact]
    public async Task Public_client_needs_no_secret_but_still_needs_pkce()
    {
        var (c, u) = await SeedClient(type: "public");
        var ok = await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier)), secret: null));
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        var noPkce = await PostToken(CodeForm(await NewCode(c, u, null), secret: null));
        Assert.Equal(HttpStatusCode.BadRequest, noPkce.StatusCode);
    }

    [Fact]
    public async Task Client_credentials_requires_the_secret()
    {
        var (c, _u) = await SeedClient();
        var form = new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["client_id"] = c.ClientId };
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostToken(form)).StatusCode);
        form["client_secret"] = "wrong";
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostToken(form)).StatusCode);
        form["client_secret"] = Secret;
        Assert.Equal(HttpStatusCode.OK, (await PostToken(form)).StatusCode);
    }

    [Fact]
    public async Task Refresh_requires_secret_and_reuse_revokes_the_family()
    {
        var (c, u) = await SeedClient();
        var first = await Body(await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier)))));
        var rt1 = first.GetProperty("refresh_token").GetString()!;
        Dictionary<string, string> R(string rt, string? sec = Secret)
        {
            var d = new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = rt, ["client_id"] = c.ClientId };
            if (sec != null) d["client_secret"] = sec; return d;
        }
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostToken(R(rt1, null))).StatusCode);
        var second = await PostToken(R(rt1));
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        var rt2 = (await Body(second)).GetProperty("refresh_token").GetString()!;
        // presenting the already-rotated token again = theft signal: it fails AND kills rt2
        Assert.Equal(HttpStatusCode.BadRequest, (await PostToken(R(rt1))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostToken(R(rt2))).StatusCode);
    }

    // ═════════════════════════════ DPoP ═════════════════════════════════════
    [Fact]
    public async Task Discovery_advertises_s256_only_and_dpop_algs()
    {
        var j = await Body(await _c.GetAsync("/.well-known/openid-configuration"));
        Assert.Equal(new[] { "S256" }, j.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(e => e.GetString()).ToArray());
        Assert.Contains("ES256", j.GetProperty("dpop_signing_alg_values_supported").EnumerateArray().Select(e => e.GetString()));
    }

    private async Task<(JsonElement tokens, Key key, OAuthClient client)> DpopLogin(bool requireDpop = false)
    {
        var (c, u) = await SeedClient(requireDpop);
        var key = new Key();
        var res = await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier))), Proof(key, "POST", Issuer + "/token"));
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        return (await Body(res), key, c);
    }

    [Fact]
    public async Task Dpop_proof_binds_the_token_to_the_key()
    {
        var (t, key, _) = await DpopLogin();
        Assert.Equal("DPoP", t.GetProperty("token_type").GetString());
        var payload = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(t.GetProperty("access_token").GetString()!.Split('.')[1])).RootElement;
        Assert.Equal(key.Jkt, payload.GetProperty("cnf").GetProperty("jkt").GetString());
    }

    [Fact]
    public async Task Dpop_proof_cannot_be_replayed()
    {
        var (c, u) = await SeedClient();
        var key = new Key();
        var proof = Proof(key, "POST", Issuer + "/token");
        Assert.Equal(HttpStatusCode.OK, (await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier))), proof)).StatusCode);
        var again = await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier))), proof);
        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
        Assert.Equal("invalid_dpop_proof", (await Body(again)).GetProperty("error").GetString());
    }

    [Theory]
    [InlineData("wrong-method")]
    [InlineData("wrong-url")]
    [InlineData("stale")]
    [InlineData("future")]
    [InlineData("wrong-typ")]
    [InlineData("alg-none")]
    [InlineData("private-jwk")]
    [InlineData("garbage")]
    public async Task Invalid_dpop_proofs_are_rejected(string kind)
    {
        var (c, u) = await SeedClient();
        var k = new Key();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var proof = kind switch
        {
            "wrong-method" => Proof(k, "GET", Issuer + "/token"),
            "wrong-url"    => Proof(k, "POST", Issuer + "/other"),
            "stale"        => Proof(k, "POST", Issuer + "/token", iat: now - 3600),
            "future"       => Proof(k, "POST", Issuer + "/token", iat: now + 3600),
            "wrong-typ"    => Proof(k, "POST", Issuer + "/token", typ: "JWT"),
            "alg-none"     => Proof(k, "POST", Issuer + "/token", alg: "none"),
            "private-jwk"  => Proof(k, "POST", Issuer + "/token", privJwk: true),
            _              => "not.a.jwt",
        };
        var res = await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier))), proof);
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Equal("invalid_dpop_proof", (await Body(res)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Proof_htu_ignores_query_and_uses_the_configured_issuer_not_the_host_header()
    {
        var (c, u) = await SeedClient();
        var k = new Key();
        var req = new HttpRequestMessage(HttpMethod.Post, "/token") { Content = new FormUrlEncodedContent(CodeForm(await NewCode(c, u, Chal(Verifier)))) };
        req.Headers.Host = "evil.example";
        req.Headers.Add("DPoP", Proof(k, "POST", Issuer + "/token?x=1#frag"));
        Assert.Equal(HttpStatusCode.OK, (await _c.SendAsync(req)).StatusCode);
    }

    [Fact]
    public async Task Client_requiring_dpop_rejects_tokens_requests_without_a_proof()
    {
        var (c, u) = await SeedClient(requireDpop: true);
        var res = await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier))));
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Equal("invalid_dpop_proof", (await Body(res)).GetProperty("error").GetString());
    }

    private HttpRequestMessage UserInfo(string scheme, string token, string? proof)
    {
        var r = new HttpRequestMessage(HttpMethod.Get, "/userinfo");
        r.Headers.Authorization = new AuthenticationHeaderValue(scheme, token);
        if (proof != null) r.Headers.Add("DPoP", proof);
        return r;
    }

    [Fact]
    public async Task Userinfo_with_bound_token_needs_dpop_scheme_and_matching_proof()
    {
        var (t, key, _) = await DpopLogin();
        var at = t.GetProperty("access_token").GetString()!;
        var url = Issuer + "/userinfo";

        var ok = await _c.SendAsync(UserInfo("DPoP", at, Proof(key, "GET", url, at)));
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal("T", (await Body(ok)).GetProperty("given_name").GetString());

        // stolen token used as a plain bearer
        Assert.Equal(HttpStatusCode.Unauthorized, (await _c.SendAsync(UserInfo("Bearer", at, null))).StatusCode);
        // stolen token + proof from the thief's own key
        var thief = await _c.SendAsync(UserInfo("DPoP", at, Proof(new Key(), "GET", url, at)));
        Assert.Equal(HttpStatusCode.Unauthorized, thief.StatusCode);
        Assert.Contains("invalid_dpop_proof", thief.Headers.WwwAuthenticate.ToString());
        // proof not bound to this token (no ath) / for another token
        Assert.Equal(HttpStatusCode.Unauthorized, (await _c.SendAsync(UserInfo("DPoP", at, Proof(key, "GET", url)))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _c.SendAsync(UserInfo("DPoP", at, Proof(key, "GET", url, "other-token")))).StatusCode);
        // no proof at all
        Assert.Equal(HttpStatusCode.Unauthorized, (await _c.SendAsync(UserInfo("DPoP", at, null))).StatusCode);
    }

    [Fact]
    public async Task Bearer_tokens_still_work_and_cannot_pose_as_dpop()
    {
        var (c, u) = await SeedClient();
        var t = await Body(await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier)))));
        var at = t.GetProperty("access_token").GetString()!;
        Assert.Equal(HttpStatusCode.OK, (await _c.SendAsync(UserInfo("Bearer", at, null))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _c.SendAsync(UserInfo("DPoP", at, Proof(new Key(), "GET", Issuer + "/userinfo", at)))).StatusCode);
    }

    [Fact]
    public async Task Revoked_access_token_is_rejected_by_userinfo()
    {
        var (c, u) = await SeedClient();
        var t = await Body(await PostToken(CodeForm(await NewCode(c, u, Chal(Verifier)))));
        var at = t.GetProperty("access_token").GetString()!;
        await _c.PostAsync("/revoke", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = at }));
        Assert.Equal(HttpStatusCode.Unauthorized, (await _c.SendAsync(UserInfo("Bearer", at, null))).StatusCode);
    }

    [Fact]
    public async Task Bound_refresh_token_only_works_with_the_same_key()
    {
        var (t, key, c) = await DpopLogin();
        var rt = t.GetProperty("refresh_token").GetString()!;
        Dictionary<string, string> R() => new()
        { ["grant_type"] = "refresh_token", ["refresh_token"] = rt, ["client_id"] = c.ClientId, ["client_secret"] = Secret };

        var none = await PostToken(R());
        Assert.Equal("invalid_dpop_proof", (await Body(none)).GetProperty("error").GetString());
        var other = await PostToken(R(), Proof(new Key(), "POST", Issuer + "/token"));
        Assert.Equal("invalid_dpop_proof", (await Body(other)).GetProperty("error").GetString());
        var good = await PostToken(R(), Proof(key, "POST", Issuer + "/token"));
        Assert.Equal(HttpStatusCode.OK, good.StatusCode);
        Assert.Equal("DPoP", (await Body(good)).GetProperty("token_type").GetString());
    }

    // ═════════════════════ unit-level helpers ═════════════════════════════════
    [Theory]
    [InlineData("127.0.0.1", false)] [InlineData("10.1.2.3", false)] [InlineData("172.16.0.1", false)]
    [InlineData("192.168.1.1", false)] [InlineData("169.254.169.254", false)] [InlineData("100.64.0.1", false)]
    [InlineData("::1", false)] [InlineData("fd00::1", false)] [InlineData("fe80::1", false)] [InlineData("::ffff:10.0.0.1", false)]
    [InlineData("8.8.8.8", true)] [InlineData("2606:4700:4700::1111", true)]
    public void SsrfGuard_blocks_private_ranges(string ip, bool isPublic) =>
        Assert.Equal(isPublic, SsrfGuard.IsPublic(System.Net.IPAddress.Parse(ip)));

    // ═════════════════════ custom providers ═══════════════════════════════════
    private static ConnectCustomProvider Dropbox() => new()
    {
        Id = "dropbox", Name = "Dropbox", Group = "dropbox",
        AuthorizeUrl = "https://www.dropbox.com/oauth2/authorize", TokenUrl = "https://api.dropboxapi.com/oauth2/token",
        RevokeUrl = "https://api.dropboxapi.com/2/auth/token/revoke", Scopes = "files.metadata.read account_info.read",
        ScopeParam = "scope", ScopeSeparator = " ", ExtraAuthorizeParams = "token_access_type=offline",
    };

    [Theory]
    [InlineData("id", "Bad Id!")]
    [InlineData("id", "google")]                                    // collides with a built-in
    [InlineData("TokenUrl", "http://api.example.com/token")]        // not https
    [InlineData("TokenUrl", "https://127.0.0.1/token")]
    [InlineData("TokenUrl", "https://169.254.169.254/latest")]
    [InlineData("TokenUrl", "https://localhost/token")]
    [InlineData("TokenUrl", "https://db.internal/token")]
    [InlineData("TokenUrl", "https://user:pw@api.example.com/token")]
    [InlineData("AuthorizeUrl", "javascript:alert(1)")]
    [InlineData("ScopeSeparator", ";")]
    [InlineData("ExtraAuthorizeParams", "redirect_uri=https://evil.example")]   // cannot override reserved params
    [InlineData("ExtraAuthorizeParams", "novalue")]
    public void Custom_provider_validation_rejects_unsafe_input(string field, string value)
    {
        var p = Dropbox();
        switch (field)
        {
            case "id": p.Id = value; break;
            case "TokenUrl": p.TokenUrl = value; break;
            case "AuthorizeUrl": p.AuthorizeUrl = value; break;
            case "ScopeSeparator": p.ScopeSeparator = value; break;
            case "ExtraAuthorizeParams": p.ExtraAuthorizeParams = value; break;
        }
        Assert.NotNull(ConnectCustomValidator.Validate(p));
    }

    [Fact]
    public void Custom_provider_in_a_builtin_group_cannot_send_its_secret_to_a_foreign_host()
    {
        var p = Dropbox(); p.Group = "google"; p.TokenUrl = "https://attacker.example.com/token";
        Assert.Contains("built-in group", ConnectCustomValidator.Validate(p));
        p.TokenUrl = "https://oauth2.googleapis.com/token"; p.AuthorizeUrl = "https://accounts.google.com/o/oauth2/v2/auth"; p.RevokeUrl = null;
        Assert.Null(ConnectCustomValidator.Validate(p));
    }

    [Fact]
    public async Task Custom_provider_added_at_runtime_works_end_to_end()
    {
        using (var scope = _f.Services.CreateScope())
        {
            var svc = scope.ServiceProvider.GetRequiredService<ConnectCustomProviderService>();
            Assert.Null(await svc.SaveAsync(Dropbox()));
            Assert.NotNull(await svc.SaveAsync(new ConnectCustomProvider { Id = "bad", Group = "bad", Name = "x", AuthorizeUrl = "http://x.com", TokenUrl = "https://x.com/t" }));
        }
        await _f.SeedGroup("dropbox", "dbx-id", "dbx-secret");
        _f.Upstream.Respond = (_, body) => FakeUpstream.Json(HttpStatusCode.OK, new { access_token = "dbx-at", refresh_token = "dbx-rt", expires_in = 14400 });

        var ids = await Body(await _c.GetAsync("/connect/v1/providers"));
        Assert.Contains("dropbox", ids.EnumerateArray().Select(e => e.GetProperty("id").GetString()));

        var ver = new string('v', 50);
        var ret = "http://127.0.0.1:5173/api/oauth/broker/return";
        var start = await _c.GetAsync($"/connect/v1/start/dropbox?challenge={ConnectService.ChallengeOf(ver)}&return={Uri.EscapeDataString(ret)}&state=s1");
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var loc = start.Headers.Location!;
        Assert.Equal("www.dropbox.com", loc.Host);
        var q = System.Web.HttpUtility.ParseQueryString(loc.Query);
        Assert.Equal("dbx-id", q["client_id"]);
        Assert.Equal("files.metadata.read account_info.read", q["scope"]);
        Assert.Equal("offline", q["token_access_type"]);
        Assert.Equal("S256", q["code_challenge_method"]);
        Assert.Equal("https://console.test/connect/callback/dropbox", q["redirect_uri"]);

        var cb = await _c.GetAsync($"/connect/callback/dropbox?code=abc&state={Uri.EscapeDataString(q["state"]!)}");
        var handoff = System.Web.HttpUtility.ParseQueryString(cb.Headers.Location!.Query)["handoff"]!;
        Assert.Contains("api.dropboxapi.com", _f.Upstream.Calls.Single().Url);       // token host came from the admin-added provider
        var claim = await _c.PostAsync("/connect/v1/claim", new StringContent(JsonSerializer.Serialize(new { handoff, verifier = ver }), Encoding.UTF8, "application/json"));
        Assert.Equal("dbx-at", (await Body(claim)).GetProperty("accessToken").GetString());

        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<ConnectCustomProviderService>().DeleteAsync("dropbox");
        var gone = await _c.GetAsync($"/connect/v1/start/dropbox?challenge={ConnectService.ChallengeOf(ver)}&return={Uri.EscapeDataString(ret)}&state=s1");
        Assert.Equal(HttpStatusCode.BadRequest, gone.StatusCode);
    }
}
