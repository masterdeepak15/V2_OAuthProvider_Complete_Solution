using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;

namespace OAuthProviderV2.Services;

// ─── JWT ──────────────────────────────────────────────────────────────────────

public interface IJwtService
{
    string GenerateAccessToken(ApplicationUser? user, OAuthClient client, string scopes, string? dpopJkt = null);
    string GenerateRefreshToken();
    ClaimsPrincipal? ValidateToken(string token);
}

public class JwtService : IJwtService
{
    private readonly IConfiguration _config;
    public JwtService(IConfiguration config) => _config = config;

    public string GenerateAccessToken(ApplicationUser? user, OAuthClient client, string scopes, string? dpopJkt = null)
    {
        var key     = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:SigningKey"]!));
        var creds   = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
        var issuer  = _config["Jwt:Issuer"];
        var claims  = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Iss, issuer!),
            new(JwtRegisteredClaimNames.Iat, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()),
            new("client_id", client.ClientId),
            new("org_id", client.OrganizationId.ToString()),
            new("scope", scopes),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
        };
        // RFC 9449 section 6: sender-constrain the token to the DPoP proof key
        if (dpopJkt != null)
            claims.Add(new("cnf", System.Text.Json.JsonSerializer.Serialize(new { jkt = dpopJkt }), JsonClaimValueTypes.Json));

        if (user != null)
        {
            claims.Add(new(JwtRegisteredClaimNames.Sub, user.Id));
            claims.Add(new(JwtRegisteredClaimNames.Email, user.Email ?? ""));
            if (user.FirstName != null) claims.Add(new("given_name", user.FirstName));
            if (user.LastName  != null) claims.Add(new("family_name", user.LastName));
        }

        var token = new JwtSecurityToken(
            issuer: issuer,
            claims: claims,
            expires: DateTime.UtcNow.AddSeconds(client.AccessTokenLifetimeSeconds),
            signingCredentials: creds);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public string GenerateRefreshToken()
    {
        var bytes = new byte[64];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }

    public ClaimsPrincipal? ValidateToken(string token)
    {
        try
        {
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:SigningKey"]!));
            var handler = new JwtSecurityTokenHandler();
            return handler.ValidateToken(token, new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey         = key,
                ValidateIssuer           = true,
                ValidIssuer              = _config["Jwt:Issuer"],
                ValidateAudience         = false,
                ClockSkew                = TimeSpan.FromSeconds(30),
            }, out _);
        }
        catch { return null; }
    }
}

// ─── OAuth ────────────────────────────────────────────────────────────────────

public interface IOAuthService
{
    Task<OAuthClient?> ValidateClientAsync(string clientId, string? clientSecret = null, int? orgId = null);
    Task<bool> ValidateRedirectUriAsync(int clientId, string redirectUri);
    Task<AuthorizationCode> CreateAuthorizationCodeAsync(int clientId, int orgId, string userId, string redirectUri, string scopes, string? codeChallenge = null, string? codeChallengeMethod = null);
    Task<(AccessToken? access, RefreshToken? refresh, string? error)> ExchangeCodeAsync(string code, string clientId, string? codeVerifier, string redirectUri, string? clientSecret = null, string? dpopJkt = null);
    Task<(AccessToken? access, RefreshToken? refresh, string? error)> ClientCredentialsAsync(string clientId, string? clientSecret = null, string? dpopJkt = null);
    Task<(AccessToken? access, RefreshToken? refresh, string? error)> RefreshTokenAsync(string refreshToken, string clientId, string? clientSecret = null, string? dpopJkt = null);
    Task<bool> RevokeTokenAsync(string token);
    Task<ApplicationUser?> GetUserFromTokenAsync(string token);
    /// <summary>Validates signature, expiry and revocation. boundJkt is the token's cnf.jkt (null = bearer token).</summary>
    Task<(bool valid, ApplicationUser? user, string? boundJkt)> InspectAccessTokenAsync(string token);
    Task<bool> ValidateCorsOriginAsync(int clientId, string origin);
    Task<bool> UserCanAccessClientAsync(string userId, OAuthClient client);
}

public class OAuthService : IOAuthService
{
    private readonly ApplicationDbContext _db;
    private readonly IJwtService _jwt;

    public OAuthService(ApplicationDbContext db, IJwtService jwt) { _db = db; _jwt = jwt; }

    public async Task<OAuthClient?> ValidateClientAsync(string clientId, string? clientSecret = null, int? orgId = null)
    {
        var query = _db.OAuthClients
            .Include(c => c.AllowedScopes)
            .Include(c => c.AllowedGrantTypes)
            .Include(c => c.RedirectUris)
            .Include(c => c.CorsOrigins)
            .Include(c => c.Organization)
            .Where(c => c.ClientId == clientId && c.IsEnabled);

        // Org isolation — only match clients belonging to the expected org
        if (orgId.HasValue)
            query = query.Where(c => c.OrganizationId == orgId.Value);

        var client = await query.FirstOrDefaultAsync();
        if (client == null) return null;

        // Block access if org is blocked
        if (client.Organization.IsBlocked) return null;

        if (clientSecret != null && !BCrypt.Net.BCrypt.Verify(clientSecret, client.ClientSecretHash))
            return null;

        return client;
    }

    public async Task<bool> ValidateRedirectUriAsync(int clientId, string redirectUri) =>
        await _db.OAuthClientRedirectUris.AnyAsync(r => r.OAuthClientId == clientId && r.Uri == redirectUri);

    public async Task<bool> ValidateCorsOriginAsync(int clientId, string origin) =>
        await _db.OAuthClientCorsOrigins.AnyAsync(c => c.OAuthClientId == clientId && c.Origin == origin);

    /// <summary>
    /// A user may authorize a client only when they belong to the client's organisation
    /// (tenant isolation) AND either administer that org or are explicitly assigned to the
    /// client's project. This is what makes project membership actually gate app access.
    /// </summary>
    public async Task<bool> UserCanAccessClientAsync(string userId, OAuthClient client)
    {
        if (string.IsNullOrEmpty(userId)) return false;

        // Tenant isolation — the user must be an active member of the client's organisation.
        var membership = await _db.OrganizationUsers
            .FirstOrDefaultAsync(ou => ou.OrganizationId == client.OrganizationId
                                    && ou.UserId == userId
                                    && ou.IsActive);
        if (membership == null) return false;

        // Org owners/admins can reach any client in their own organisation.
        if (membership.Role is "owner" or "admin") return true;

        // Everyone else must be assigned to the client's project.
        return await _db.ProjectUsers
            .AnyAsync(pu => pu.ProjectId == client.ProjectId && pu.UserId == userId);
    }

    public async Task<AuthorizationCode> CreateAuthorizationCodeAsync(int clientId, int orgId, string userId, string redirectUri, string scopes, string? codeChallenge = null, string? codeChallengeMethod = null)
    {
        var code = new AuthorizationCode
        {
            OAuthClientId        = clientId,
            OrganizationId       = orgId,
            UserId               = userId,
            Code                 = GenerateCode(),
            RedirectUri          = redirectUri,
            Scopes               = scopes,
            CodeChallenge        = codeChallenge,
            CodeChallengeMethod  = codeChallengeMethod,
            ExpiresAt            = DateTime.UtcNow.AddMinutes(10),
        };
        _db.AuthorizationCodes.Add(code);
        await _db.SaveChangesAsync();
        return code;
    }

    /// <summary>Confidential clients must prove their secret at the token endpoint; public clients rely on PKCE.</summary>
    private async Task<(OAuthClient? client, string? error)> AuthenticateClientAsync(string clientId, string? secret)
    {
        var client = await ValidateClientAsync(clientId);
        if (client == null) return (null, "invalid_client");
        if (client.ClientType != "public" &&
            (string.IsNullOrEmpty(secret) || !BCrypt.Net.BCrypt.Verify(secret, client.ClientSecretHash)))
            return (null, "invalid_client");
        return (client, null);
    }

    public async Task<(AccessToken?, RefreshToken?, string?)> ExchangeCodeAsync(string code, string clientId, string? codeVerifier, string redirectUri, string? clientSecret = null, string? dpopJkt = null)
    {
        var (client, authError) = await AuthenticateClientAsync(clientId, clientSecret);
        if (client == null) return (null, null, authError);
        if (client.RequireDpop && dpopJkt == null) return (null, null, "invalid_dpop_proof");

        var authCode = await _db.AuthorizationCodes.Include(c => c.User)
            .FirstOrDefaultAsync(c => c.Code == code && !c.IsUsed && c.ExpiresAt > DateTime.UtcNow);

        if (authCode == null || authCode.OAuthClientId != client.Id) return (null, null, "invalid_grant");
        if (authCode.RedirectUri != redirectUri) return (null, null, "redirect_uri_mismatch");

        // PKCE (RFC 7636) is mandatory for every authorization-code exchange, S256 only (no "plain").
        if (authCode.CodeChallenge == null || !string.Equals(authCode.CodeChallengeMethod, "S256", StringComparison.OrdinalIgnoreCase))
            return (null, null, "invalid_grant");
        if (string.IsNullOrEmpty(codeVerifier)) return (null, null, "code_verifier_required");
        if (!IsValidVerifier(codeVerifier) || !VerifyCodeChallenge(authCode.CodeChallenge, codeVerifier))
            return (null, null, "invalid_grant");

        // single use, atomically: two concurrent exchanges of one code cannot both succeed
        var claimed = await _db.AuthorizationCodes.Where(c => c.Id == authCode.Id && !c.IsUsed)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.IsUsed, true));
        if (claimed != 1) return (null, null, "invalid_grant");
        var (access, refresh) = await IssueTokensAsync(client, authCode.User, authCode.Scopes, dpopJkt);
        await _db.SaveChangesAsync();
        return (access, refresh, null);
    }

    public async Task<(AccessToken?, RefreshToken?, string?)> ClientCredentialsAsync(string clientId, string? clientSecret = null, string? dpopJkt = null)
    {
        var (client, authError) = await AuthenticateClientAsync(clientId, clientSecret);
        if (client == null) return (null, null, authError);
        if (client.ClientType == "public") return (null, null, "unauthorized_client");
        if (client.RequireDpop && dpopJkt == null) return (null, null, "invalid_dpop_proof");
        if (!client.AllowedGrantTypes.Any(g => g.GrantType == "client_credentials"))
            return (null, null, "unauthorized_client");

        var scopes = string.Join(" ", client.AllowedScopes.Select(s => s.Scope));
        var (access, refresh) = await IssueTokensAsync(client, null, scopes, dpopJkt);
        await _db.SaveChangesAsync();
        return (access, refresh, null);
    }

    public async Task<(AccessToken?, RefreshToken?, string?)> RefreshTokenAsync(string refreshToken, string clientId, string? clientSecret = null, string? dpopJkt = null)
    {
        var (client, authError) = await AuthenticateClientAsync(clientId, clientSecret);
        if (client == null) return (null, null, authError);

        var rt = await _db.RefreshTokens.Include(t => t.User)
            .FirstOrDefaultAsync(t => t.Token == refreshToken && t.ExpiresAt > DateTime.UtcNow);

        if (rt == null || rt.OAuthClientId != client.Id) return (null, null, "invalid_grant");

        // Reuse of an already-rotated/revoked refresh token signals theft: kill the whole family.
        if (rt.IsRevoked)
        {
            await _db.RefreshTokens.Where(t => t.OAuthClientId == client.Id && t.UserId == rt.UserId && !t.IsRevoked)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true));
            return (null, null, "invalid_grant");
        }

        // DPoP: a bound refresh token is only usable with a proof from the same key.
        if ((rt.DpopJkt != null && rt.DpopJkt != dpopJkt) || (client.RequireDpop && dpopJkt == null))
            return (null, null, "invalid_dpop_proof");

        rt.IsRevoked = true;
        var (access, refresh) = await IssueTokensAsync(client, rt.User, rt.Scopes, dpopJkt);
        await _db.SaveChangesAsync();
        return (access, refresh, null);
    }

    public async Task<bool> RevokeTokenAsync(string token)
    {
        var at = await _db.AccessTokens.FirstOrDefaultAsync(t => t.Token == token);
        if (at != null) { at.IsRevoked = true; await _db.SaveChangesAsync(); return true; }
        var rt = await _db.RefreshTokens.FirstOrDefaultAsync(t => t.Token == token);
        if (rt != null) { rt.IsRevoked = true; await _db.SaveChangesAsync(); return true; }
        return false;
    }

    public async Task<ApplicationUser?> GetUserFromTokenAsync(string token) =>
        (await InspectAccessTokenAsync(token)).user;

    public async Task<(bool valid, ApplicationUser? user, string? boundJkt)> InspectAccessTokenAsync(string token)
    {
        var principal = _jwt.ValidateToken(token);
        if (principal == null) return (false, null, null);

        // must still be a live, unrevoked token we issued
        var now = DateTime.UtcNow;
        if (!await _db.AccessTokens.AnyAsync(t => t.Token == token && !t.IsRevoked && t.ExpiresAt > now))
            return (false, null, null);

        string? jkt = null;
        var cnf = principal.FindFirst("cnf")?.Value;
        if (cnf != null)
        {
            try { jkt = System.Text.Json.JsonDocument.Parse(cnf).RootElement.GetProperty("jkt").GetString(); }
            catch (Exception e) when (e is System.Text.Json.JsonException or KeyNotFoundException or InvalidOperationException)
            { return (false, null, null); }
        }

        var userId = principal.FindFirst("sub")?.Value ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        var user = userId == null ? null : await _db.Users.FindAsync(userId);
        return (true, user, jkt);
    }

    private async Task<(AccessToken access, RefreshToken? refresh)> IssueTokensAsync(OAuthClient client, ApplicationUser? user, string scopes, string? dpopJkt = null)
    {
        var jwtToken = _jwt.GenerateAccessToken(user, client, scopes, dpopJkt);
        var access = new AccessToken
        {
            OAuthClientId  = client.Id,
            OrganizationId = client.OrganizationId,
            UserId         = user?.Id,
            Token          = jwtToken,
            Scopes         = scopes,
            DpopJkt        = dpopJkt,
            ExpiresAt      = DateTime.UtcNow.AddSeconds(client.AccessTokenLifetimeSeconds),
        };
        _db.AccessTokens.Add(access);

        RefreshToken? refresh = null;
        if (client.AllowedGrantTypes.Any(g => g.GrantType == "refresh_token") || user != null)
        {
            refresh = new RefreshToken
            {
                OAuthClientId  = client.Id,
                OrganizationId = client.OrganizationId,
                UserId         = user?.Id,
                Token          = _jwt.GenerateRefreshToken(),
                Scopes         = scopes,
                DpopJkt        = dpopJkt,
                ExpiresAt      = DateTime.UtcNow.AddDays(client.RefreshTokenLifetimeDays),
            };
            _db.RefreshTokens.Add(refresh);
        }

        return (access, refresh);
    }

    private static string GenerateCode()
    {
        var bytes = new byte[32];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }

    /// <summary>RFC 7636 section 4.1: 43-128 chars of [A-Za-z0-9-._~].</summary>
    public static bool IsValidVerifier(string v) =>
        v.Length is >= 43 and <= 128 && v.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~');

    /// <summary>RFC 7636 section 4.2: challenge = BASE64URL(SHA256(verifier)); compared in constant time.</summary>
    public static bool VerifyCodeChallenge(string challenge, string verifier)
    {
        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(verifier));
        var computed = Encoding.ASCII.GetBytes(Convert.ToBase64String(hash).Replace("+", "-").Replace("/", "_").TrimEnd('='));
        var expected = Encoding.ASCII.GetBytes(challenge);
        return computed.Length == expected.Length && CryptographicOperations.FixedTimeEquals(computed, expected);
    }
}
