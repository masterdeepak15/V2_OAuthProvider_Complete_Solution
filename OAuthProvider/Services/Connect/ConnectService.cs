using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;

namespace OAuthProviderV2.Services.Connect;

public sealed record NormalizedTokens(
    string AccessToken, string? RefreshToken, int? ExpiresIn, string[] Scopes, string? Account);

public sealed record RefreshResult(string AccessToken, string? RefreshToken, int? ExpiresIn);
public sealed record ProviderInfo(string Id, string Name, string Kind, bool Ready, string? ClientId);

public enum RefreshOutcome { Ok, InvalidGrant, Upstream }

public sealed class ConnectService
{
    public const string HttpClientName = "connect-upstream";
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private static readonly TimeSpan StateLifetime = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan HandoffLifetime = TimeSpan.FromSeconds(120);

    private readonly ApplicationDbContext _db;
    private readonly ConnectCrypto _crypto;
    private readonly IHttpClientFactory _http;
    private readonly IConfiguration _cfg;
    private readonly ILogger<ConnectService> _log;

    public ConnectService(ApplicationDbContext db, ConnectCrypto crypto, IHttpClientFactory http,
        IConfiguration cfg, ILogger<ConnectService> log)
    {
        _db = db; _crypto = crypto; _http = http; _cfg = cfg; _log = log;
    }

    // ── helpers ──────────────────────────────────────────────────────────────
    public static string Sha256Hex(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)));
    public static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    public static string RandomToken(int bytes = 32) => B64Url(RandomNumberGenerator.GetBytes(bytes));
    public static string ChallengeOf(string verifier) => B64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    private string PublicBase =>
        (_cfg["Connect:PublicBaseUrl"] ?? _cfg["Jwt:Issuer"] ?? "https://localhost").TrimEnd('/');

    public string CallbackUrl(string group) => $"{PublicBase}/connect/callback/{group}";

    private async Task Audit(string provider, string outcome, int orgId = 0)
    {
        _db.ConnectEvents.Add(new ConnectEvent { OrganizationId = orgId, Provider = provider, Outcome = outcome });
        await _db.SaveChangesAsync();
    }

    /// <summary>
    /// AES-GCM associated data for a stored client secret. It binds the ciphertext to its organization and group,
    /// so a secret copied into another org's (or group's) row fails authentication instead of being used.
    /// Org 0 keeps the original context, so existing platform secrets stay readable.
    /// </summary>
    public static string SecretContext(int orgId, string group) =>
        orgId == 0 ? $"group-secret:{group}" : $"group-secret:{orgId}:{group}";

    /// <summary>Org 0 (platform) is always allowed; an org needs to be active, not blocked and entitled by the super admin.</summary>
    private async Task<bool> OrgEligibleAsync(int orgId) =>
        orgId == 0 || await _db.Organizations.AsNoTracking()
            .AnyAsync(o => o.Id == orgId && o.IsActive && !o.IsBlocked && o.BrokerEnabled);

    /// <summary>Maps the public org slug a client sends to an id. Null slug = platform (0). Unknown/ineligible = null.</summary>
    public async Task<int?> ResolveOrgAsync(string? slug)
    {
        if (string.IsNullOrEmpty(slug)) return 0;
        if (slug.Length > 64) return null;
        slug = slug.ToLowerInvariant();
        var id = await _db.Organizations.AsNoTracking().Where(o => o.Slug == slug).Select(o => (int?)o.Id).FirstOrDefaultAsync();
        return id != null && await OrgEligibleAsync(id.Value) ? id : null;
    }

    /// <summary>
    /// Where the browser may be sent back. Platform: the fixed Friend forms. Organization: exactly a redirect URI
    /// registered on one of that organization's enabled clients (no query/fragment, https or loopback http).
    /// </summary>
    public async Task<bool> IsAllowedReturnAsync(int orgId, string? ret)
    {
        if (orgId == 0) return IsAllowedReturn(ret);
        if (string.IsNullOrEmpty(ret) || ret.Length > 500) return false;
        if (ret.Any(c => c < 0x21 || c > 0x7e) || ret.Contains('\\') || ret.Contains('?') || ret.Contains('#') || ret.Contains('@'))
            return false;
        if (!Uri.TryCreate(ret, UriKind.Absolute, out var u) || !string.IsNullOrEmpty(u.UserInfo)) return false;
        var loopbackHttp = u.Scheme == "http" && (u.Host == "127.0.0.1" || u.Host == "localhost");
        if (u.Scheme != "https" && !loopbackHttp) return false;
        return await _db.OAuthClients.AsNoTracking()
            .Where(c => c.OrganizationId == orgId && c.IsEnabled)
            .AnyAsync(c => c.RedirectUris.Any(r => r.Uri == ret));
    }

    /// <summary>The five accepted forms for the Friend return address (BROKER-SPEC 2.2).</summary>
    public static bool IsAllowedReturn(string? ret)
    {
        if (string.IsNullOrEmpty(ret) || ret.Length > 300) return false;
        if (ret.Any(c => c < 0x21 || c > 0x7e) || ret.Contains('\\') || ret.Contains('?') || ret.Contains('#') || ret.Contains('@'))
            return false;
        if (!Uri.TryCreate(ret, UriKind.Absolute, out var u)) return false;
        if (u.AbsolutePath != "/api/oauth/broker/return" || !string.IsNullOrEmpty(u.UserInfo)) return false;
        if (u.Scheme == "http")
        {
            if (u.Host != "127.0.0.1" && u.Host != "localhost") return false;
            return !u.IsDefaultPort && u.Port is >= 1024 and <= 65535
                   && ret.StartsWith($"http://{u.Host}:{u.Port}/", StringComparison.Ordinal);
        }
        return u.Scheme == "https" && u.Host.Length > 0;
    }

    private static bool IsB64Url(string? s, int min, int max) =>
        s != null && s.Length >= min && s.Length <= max &&
        s.All(c => char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_');

    // ── 1. providers ─────────────────────────────────────────────────────────
    public async Task<List<ProviderInfo>> ListProvidersAsync(int orgId = 0)
    {
        var list = new List<ProviderInfo>();
        if (!await OrgEligibleAsync(orgId)) return list;
        var settings = await _db.ConnectGroupSettings.AsNoTracking().Where(s => s.OrganizationId == orgId).ToDictionaryAsync(s => s.Group);
        foreach (var p in ConnectCatalog.ForOrg(orgId))
        {
            if (!settings.TryGetValue(p.Group, out var s) || string.IsNullOrWhiteSpace(s.ClientId)) continue;
            var device = p.Kind == ProviderKind.Device;
            if (!device && string.IsNullOrEmpty(s.EncryptedSecret)) continue;   // not configured: omit
            list.Add(new ProviderInfo(p.Id, p.Name, device ? "device" : "relay", s.Enabled, device ? s.ClientId : null));
        }
        return list;
    }

    /// <summary>The only place client credentials are read: always for one org, and only while that org is eligible.</summary>
    private async Task<(string clientId, string secret)?> ReadyCredentialsAsync(int orgId, ConnectProvider p)
    {
        if (!await OrgEligibleAsync(orgId)) return null;
        var s = await _db.ConnectGroupSettings.AsNoTracking()
            .FirstOrDefaultAsync(x => x.OrganizationId == orgId && x.Group == p.Group);
        if (s is not { Enabled: true } || string.IsNullOrWhiteSpace(s.ClientId) || string.IsNullOrEmpty(s.EncryptedSecret))
            return null;
        var secret = _crypto.Decrypt(s.EncryptedSecret, SecretContext(orgId, p.Group));
        return secret == null ? null : (s.ClientId!, secret);
    }

    // ── 2. start ─────────────────────────────────────────────────────────────
    /// <returns>Redirect URL, or null when the request is invalid (caller answers 400).</returns>
    public async Task<string?> StartAsync(string provider, string? challenge, string? ret, string? state, int orgId = 0)
    {
        var p = ConnectCatalog.Find(provider, orgId);
        if (p is not { Kind: ProviderKind.Relay }) return null;
        if (!IsB64Url(challenge, 43, 43) || !await IsAllowedReturnAsync(orgId, ret)) return null;
        if (state is { Length: > 512 } || (state != null && state.Any(char.IsControl))) return null;
        var creds = await ReadyCredentialsAsync(orgId, p);
        if (creds == null) return null;

        var upstreamState = RandomToken();
        var verifier = RandomToken();
        _db.ConnectStates.Add(new ConnectState
        {
            StateHash = Sha256Hex(upstreamState),
            OrganizationId = orgId,
            Provider = p.Id,
            FriendChallenge = challenge!,
            ReturnUrl = ret!,
            FriendState = state ?? "",
            EncryptedUpstreamVerifier = _crypto.Encrypt(verifier, "upstream-verifier"),
            ExpiresAt = DateTime.UtcNow + StateLifetime,
        });
        await _db.SaveChangesAsync();

        var q = new List<(string, string)>
        {
            ("response_type", "code"),
            ("client_id", creds.Value.clientId),
            ("redirect_uri", CallbackUrl(p.Group)),
            ("state", upstreamState),
            ("code_challenge", ChallengeOf(verifier)),
            ("code_challenge_method", "S256"),
        };
        if (!string.IsNullOrEmpty(p.Scopes))
            q.Add((p.ScopeParam, p.ScopeSeparator == " " ? p.Scopes : p.Scopes.Replace(" ", p.ScopeSeparator)));
        q.AddRange(p.ExtraAuthorizeParams.Select(e => (e.Key, e.Value)));

        await Audit(p.Id, "started", orgId);
        return p.AuthorizeUrl + "?" + string.Join("&", q.Select(kv => $"{Uri.EscapeDataString(kv.Item1)}={Uri.EscapeDataString(kv.Item2)}"));
    }

    // ── 3. callback ──────────────────────────────────────────────────────────
    /// <returns>Where to redirect the browser, or null if no valid state (caller shows a generic page).</returns>
    public async Task<string?> CallbackAsync(string group, string? code, string? state, string? error)
    {
        if (string.IsNullOrEmpty(state) || state.Length > 512) return null;
        var hash = Sha256Hex(state);
        var rec = await _db.ConnectStates.AsNoTracking().FirstOrDefaultAsync(s => s.StateHash == hash);
        if (rec == null) return null;
        // single use: only the request that actually deletes the row proceeds
        if (await _db.ConnectStates.Where(s => s.StateHash == hash).ExecuteDeleteAsync() != 1) return null;
        if (rec.ExpiresAt < DateTime.UtcNow) return null;

        // The org comes from the state row we created in StartAsync, never from the callback URL.
        var orgId = rec.OrganizationId;
        var p = ConnectCatalog.Find(rec.Provider, orgId);
        if (p == null || p.Group != group) return null;

        string Back(string err) => $"{rec.ReturnUrl}?error={err}&state={Uri.EscapeDataString(rec.FriendState)}";

        if (!string.IsNullOrEmpty(error))
        {
            var refused = error == "access_denied";
            await Audit(p.Id, refused ? "refused" : "failed", orgId);
            return Back(refused ? "access_denied" : "failed");
        }
        if (string.IsNullOrEmpty(code) || code.Length > 2048) { await Audit(p.Id, "failed", orgId); return Back("failed"); }

        try
        {
            var creds = await ReadyCredentialsAsync(orgId, p);
            var verifier = _crypto.Decrypt(rec.EncryptedUpstreamVerifier, "upstream-verifier");
            if (creds == null || verifier == null) throw new UpstreamException();

            var (status, doc) = await PostFormAsync(p, p.TokenUrl!, new()
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["redirect_uri"] = CallbackUrl(p.Group),
                ["code_verifier"] = verifier,
            }, creds.Value.clientId, creds.Value.secret);

            using (doc)
            {
                var tokens = status is >= 200 and < 300 && doc != null ? Normalize(p, doc.RootElement) : null;
                if (tokens == null) throw new UpstreamException();

                var handoffId = RandomToken();
                _db.ConnectHandoffs.Add(new ConnectHandoff
                {
                    HandoffHash = Sha256Hex(handoffId),
                    Challenge = rec.FriendChallenge,
                    EncryptedTokens = _crypto.Encrypt(JsonSerializer.Serialize(tokens, Json), "handoff"),
                    ExpiresAt = DateTime.UtcNow + HandoffLifetime,
                });
                await _db.SaveChangesAsync();
                await Audit(p.Id, "connected", orgId);
                return $"{rec.ReturnUrl}?handoff={Uri.EscapeDataString(handoffId)}&state={Uri.EscapeDataString(rec.FriendState)}";
            }
        }
        catch (UpstreamException)
        {
            _log.LogWarning("Connect: token exchange failed for {Provider}", p.Id);
            await Audit(p.Id, "failed", orgId);
            return Back("failed");
        }
    }

    // ── 4. claim ─────────────────────────────────────────────────────────────
    public async Task<NormalizedTokens?> ClaimAsync(string? handoff, string? verifier)
    {
        if (string.IsNullOrEmpty(handoff) || handoff.Length > 128 || string.IsNullOrEmpty(verifier) || verifier.Length > 256)
            return null;
        var hash = Sha256Hex(handoff);
        var rec = await _db.ConnectHandoffs.AsNoTracking().FirstOrDefaultAsync(h => h.HandoffHash == hash);
        if (rec == null) return null;
        // one attempt only: delete first, whatever the verifier turns out to be
        if (await _db.ConnectHandoffs.Where(h => h.HandoffHash == hash).ExecuteDeleteAsync() != 1) return null;
        if (rec.ExpiresAt < DateTime.UtcNow) return null;

        var computed = Encoding.ASCII.GetBytes(ChallengeOf(verifier));
        var expected = Encoding.ASCII.GetBytes(rec.Challenge);
        if (computed.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(computed, expected)) return null;

        var json = _crypto.Decrypt(rec.EncryptedTokens, "handoff");
        return json == null ? null : JsonSerializer.Deserialize<NormalizedTokens>(json, Json);
    }

    // ── 5. refresh ───────────────────────────────────────────────────────────
    public async Task<(RefreshOutcome outcome, RefreshResult? result)> RefreshAsync(string? provider, string? refreshToken, int orgId = 0)
    {
        var p = ConnectCatalog.Find(provider, orgId);
        if (p is not { Kind: ProviderKind.Relay } || string.IsNullOrEmpty(refreshToken) || refreshToken.Length > 4096)
            return (RefreshOutcome.InvalidGrant, null);
        var creds = await ReadyCredentialsAsync(orgId, p);
        if (creds == null) return (RefreshOutcome.Upstream, null);

        try
        {
            var (status, doc) = await PostFormAsync(p, p.TokenUrl!, new()
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refreshToken,
            }, creds.Value.clientId, creds.Value.secret);

            using (doc)
            {
                var root = doc?.RootElement;
                var err = root is { ValueKind: JsonValueKind.Object } r ? Str(r, "error") : null;
                if (p.Id == "slack" && root is { ValueKind: JsonValueKind.Object } sr &&
                    sr.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.False)
                {
                    if (err is "invalid_refresh_token" or "invalid_grant" or "token_revoked" or "token_expired"
                        or "invalid_client" or "bad_client_secret" or "invalid_code")
                    {
                        await Audit(p.Id, "failed", orgId);
                        return (RefreshOutcome.InvalidGrant, null);
                    }
                    await Audit(p.Id, "failed", orgId);
                    return (RefreshOutcome.Upstream, null);
                }
                if (status is 400 or 401 && (err is "invalid_grant" or "invalid_client" or "unauthorized_client"))
                {
                    await Audit(p.Id, "failed", orgId);
                    return (RefreshOutcome.InvalidGrant, null);
                }
                var t = status is >= 200 and < 300 && root is { ValueKind: JsonValueKind.Object } ? Normalize(p, root.Value) : null;
                if (t == null) { await Audit(p.Id, "failed", orgId); return (RefreshOutcome.Upstream, null); }
                await Audit(p.Id, "refreshed", orgId);
                return (RefreshOutcome.Ok, new RefreshResult(t.AccessToken, t.RefreshToken, t.ExpiresIn));
            }
        }
        catch (UpstreamException)
        {
            _log.LogWarning("Connect: refresh upstream failure for {Provider}", p.Id);
            await Audit(p.Id, "failed", orgId);
            return (RefreshOutcome.Upstream, null);
        }
    }

    // ── 6. revoke (best effort) ──────────────────────────────────────────────
    public async Task RevokeAsync(string? provider, string? token, int orgId = 0)
    {
        var p = ConnectCatalog.Find(provider, orgId);
        if (p?.RevokeUrl == null || string.IsNullOrEmpty(token) || token.Length > 4096) return;
        try
        {
            var creds = await ReadyCredentialsAsync(orgId, p);
            if (creds == null) return;
            var req = new HttpRequestMessage(HttpMethod.Post, p.RevokeUrl);
            if (p.Id == "slack") req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            else req.Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = token });
            using var resp = await SendAsync(req);
            await Audit(p.Id, "revoked", orgId);
        }
        catch (UpstreamException) { /* best effort */ }
    }

    // ── upstream plumbing ────────────────────────────────────────────────────
    private sealed class UpstreamException : Exception { }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req)
    {
        var uri = req.RequestUri!;
        if (uri.Scheme != Uri.UriSchemeHttps || !ConnectCatalog.IsAllowedHost(uri.Host))
            throw new UpstreamException();
        try
        {
            var client = _http.CreateClient(HttpClientName);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            return await client.SendAsync(req, cts.Token);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            throw new UpstreamException();   // never carry the inner message (may contain URLs/params)
        }
    }

    private async Task<(int status, JsonDocument? doc)> PostFormAsync(
        ConnectProvider p, string url, Dictionary<string, string> form, string clientId, string secret)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (p.TokenBasicAuth)
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{secret}")));
        else { form["client_id"] = clientId; form["client_secret"] = secret; }
        req.Content = new FormUrlEncodedContent(form);

        using var resp = await SendAsync(req);
        var body = await resp.Content.ReadAsByteArrayAsync();
        if (body.Length > 256 * 1024) throw new UpstreamException();
        JsonDocument? doc = null;
        try { doc = JsonDocument.Parse(body); } catch (JsonException) { }
        return ((int)resp.StatusCode, doc);
    }

    // ── normalisation (BROKER-SPEC 2.3) ──────────────────────────────────────
    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;

    private static int? Int(JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n)) return n > 0 ? n : null;
        if (v.ValueKind == JsonValueKind.String && int.TryParse(v.GetString(), out var m)) return m > 0 ? m : null;
        return null;
    }

    public static NormalizedTokens? Normalize(ConnectProvider p, JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        var src = root;
        string? account = null;

        if (p.Id == "slack")
        {
            if (root.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.False) return null;
            if (root.TryGetProperty("authed_user", out var au) && au.ValueKind == JsonValueKind.Object) src = au;
            if (root.TryGetProperty("team", out var team)) account = Str(team, "name");
        }

        var access = Str(src, "access_token");
        if (string.IsNullOrEmpty(access)) return null;

        var scopeStr = Str(src, "scope") ?? Str(root, "scope");
        var scopes = string.IsNullOrWhiteSpace(scopeStr)
            ? p.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            : scopeStr.Split(new[] { ' ', ',' }, StringSplitOptions.RemoveEmptyEntries);

        if (p.Group is "google" or "microsoft") account ??= EmailFromIdToken(Str(root, "id_token"));

        return new NormalizedTokens(access, Str(src, "refresh_token"), Int(src, "expires_in"), scopes, account);
    }

    private static string? EmailFromIdToken(string? idToken)
    {
        try
        {
            var parts = idToken?.Split('.');
            if (parts is not { Length: 3 }) return null;
            var b = parts[1].Replace('-', '+').Replace('_', '/');
            b = b.PadRight(b.Length + (4 - b.Length % 4) % 4, '=');
            using var d = JsonDocument.Parse(Convert.FromBase64String(b));
            return Str(d.RootElement, "email") ?? Str(d.RootElement, "preferred_username");
        }
        catch (Exception e) when (e is FormatException or JsonException) { return null; }   // label only
    }

    // ── purge (used by hosted service) ───────────────────────────────────────
    public async Task PurgeAsync()
    {
        var now = DateTime.UtcNow;
        await _db.ConnectHandoffs.Where(h => h.ExpiresAt < now).ExecuteDeleteAsync();
        await _db.ConnectStates.Where(s => s.ExpiresAt < now).ExecuteDeleteAsync();
        await _db.ConnectEvents.Where(e => e.At < now.AddDays(-90)).ExecuteDeleteAsync();
        // Published retention (privacy policy): audit and firewall logs are kept for 12 months.
        await _db.AuditLogs.Where(l => l.CreatedAt < now.AddDays(-365)).ExecuteDeleteAsync();
        await _db.WafEvents.Where(w => w.CreatedAt < now.AddDays(-365)).ExecuteDeleteAsync();

        // A deleted organization must not leave encrypted secrets or providers behind.
        await _db.ConnectGroupSettings.Where(s => s.OrganizationId != 0 && !_db.Organizations.Any(o => o.Id == s.OrganizationId)).ExecuteDeleteAsync();
        await _db.ConnectCustomProviders.Where(p => p.OrganizationId != 0 && !_db.Organizations.Any(o => o.Id == p.OrganizationId)).ExecuteDeleteAsync();
    }
}

public sealed class ConnectPurgeService : BackgroundService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<ConnectPurgeService> _log;
    public ConnectPurgeService(IServiceScopeFactory scopes, ILogger<ConnectPurgeService> log) { _scopes = scopes; _log = log; }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
        {
            try
            {
                using var scope = _scopes.CreateScope();
                await scope.ServiceProvider.GetRequiredService<ConnectService>().PurgeAsync();
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                _log.LogWarning("Connect purge failed: {Type}", e.GetType().Name);
            }
        }
    }
}
