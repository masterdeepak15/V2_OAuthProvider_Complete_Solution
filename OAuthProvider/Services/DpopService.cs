using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace OAuthProviderV2.Services;

public enum DpopStatus { Absent, Valid, Invalid }

/// <param name="Jkt">RFC 7638 thumbprint of the proof key (the value stored in the token's cnf.jkt).</param>
public sealed record DpopResult(DpopStatus Status, string? Jkt = null)
{
    public static readonly DpopResult Absent = new(DpopStatus.Absent);
    public static readonly DpopResult Invalid = new(DpopStatus.Invalid);
}

public interface IDpopService
{
    /// <summary>Validates the request's DPoP proof (RFC 9449 section 4.3). Pass accessToken for resource requests (checks ath).</summary>
    Task<DpopResult> ValidateAsync(HttpRequest request, string? accessToken = null);
    static string AlgorithmsHeader => "ES256 RS256 PS256";
}

public sealed class DpopService : IDpopService
{
    public static readonly string[] Algorithms = { "ES256", "RS256", "PS256" };
    private static readonly string[] PrivateMembers = { "d", "p", "q", "dp", "dq", "qi", "k", "oth" };
    private static readonly TimeSpan MaxAge = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan MaxFuture = TimeSpan.FromSeconds(30);

    private readonly IMemoryCache _cache;
    private readonly IConfiguration _cfg;
    private readonly ILogger<DpopService> _log;

    public DpopService(IMemoryCache cache, IConfiguration cfg, ILogger<DpopService> log)
    { _cache = cache; _cfg = cfg; _log = log; }

    // htu is built from the configured public issuer, never from the (spoofable) Host header.
    private string ExpectedHtu(HttpRequest r) =>
        (_cfg["Jwt:Issuer"] ?? $"{r.Scheme}://{r.Host}").TrimEnd('/') + r.Path.Value;

    public async Task<DpopResult> ValidateAsync(HttpRequest request, string? accessToken = null)
    {
        var headers = request.Headers["DPoP"];
        if (headers.Count == 0) return DpopResult.Absent;
        if (headers.Count != 1 || string.IsNullOrWhiteSpace(headers[0]) || headers[0]!.Length > 8192)
            return DpopResult.Invalid;
        var proof = headers[0]!;

        try
        {
            var parts = proof.Split('.');
            if (parts.Length != 3) return DpopResult.Invalid;

            using var header = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(parts[0]));
            var h = header.RootElement;
            if (h.ValueKind != JsonValueKind.Object) return DpopResult.Invalid;
            if (Str(h, "typ") != "dpop+jwt") return DpopResult.Invalid;
            var alg = Str(h, "alg");
            if (alg == null || !Algorithms.Contains(alg)) return DpopResult.Invalid;      // rejects none / HS*
            if (!h.TryGetProperty("jwk", out var jwkEl) || jwkEl.ValueKind != JsonValueKind.Object) return DpopResult.Invalid;
            foreach (var m in PrivateMembers)
                if (jwkEl.TryGetProperty(m, out _)) return DpopResult.Invalid;            // must be a public key

            var jwk = new JsonWebKey(jwkEl.GetRawText());
            if (jwk.Kty == JsonWebAlgorithmsKeyTypes.RSA)
            {
                if (alg == "ES256" || Base64UrlEncoder.DecodeBytes(jwk.N).Length < 256) return DpopResult.Invalid;   // >= 2048-bit
            }
            else if (jwk.Kty == JsonWebAlgorithmsKeyTypes.EllipticCurve)
            {
                if (alg != "ES256" || jwk.Crv != JsonWebKeyECTypes.P256) return DpopResult.Invalid;
            }
            else return DpopResult.Invalid;

            var result = await new JsonWebTokenHandler().ValidateTokenAsync(proof, new TokenValidationParameters
            {
                IssuerSigningKey = jwk,
                ValidAlgorithms = Algorithms,
                RequireSignedTokens = true,
                ValidateIssuer = false, ValidateAudience = false, ValidateLifetime = false,
                ValidTypes = new[] { "dpop+jwt" },
            });
            if (!result.IsValid) return DpopResult.Invalid;

            var jti = Claim(result, "jti");
            var htm = Claim(result, "htm");
            var htu = Claim(result, "htu");
            if (string.IsNullOrEmpty(jti) || jti.Length > 256 || htm != request.Method || string.IsNullOrEmpty(htu))
                return DpopResult.Invalid;
            if (!HtuMatches(htu, ExpectedHtu(request))) return DpopResult.Invalid;

            if (!result.Claims.TryGetValue("iat", out var iatObj) || !long.TryParse(iatObj.ToString(), out var iat))
                return DpopResult.Invalid;
            var age = DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(iat);
            if (age > MaxAge || age < -MaxFuture) return DpopResult.Invalid;

            if (accessToken != null)
            {
                var ath = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
                if (!FixedEquals(Claim(result, "ath"), ath)) return DpopResult.Invalid;
            }

            var jkt = Base64UrlEncoder.Encode(jwk.ComputeJwkThumbprint());

            // Replay protection: a (key, jti) pair is accepted once within the acceptance window.
            lock (_cache)
            {
                var key = $"dpop:{jkt}:{jti}";
                if (_cache.TryGetValue(key, out _)) return DpopResult.Invalid;
                _cache.Set(key, true, MaxAge + MaxFuture + TimeSpan.FromSeconds(30));
            }
            return new DpopResult(DpopStatus.Valid, jkt);
        }
        catch (Exception e) when (e is JsonException or FormatException or ArgumentException or CryptographicException or SecurityTokenException)
        {
            _log.LogInformation("DPoP proof rejected: {Type}", e.GetType().Name);   // no proof content in logs
            return DpopResult.Invalid;
        }
    }

    private static string? Str(JsonElement e, string n) =>
        e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static string? Claim(TokenValidationResult r, string n) =>
        r.Claims.TryGetValue(n, out var v) ? v?.ToString() : null;

    private static bool FixedEquals(string? a, string b) =>
        a != null && a.Length == b.Length &&
        CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(a), Encoding.ASCII.GetBytes(b));

    private static bool HtuMatches(string proofHtu, string expected)
    {
        if (!Uri.TryCreate(proofHtu, UriKind.Absolute, out var u)) return false;
        var norm = $"{u.Scheme}://{u.Authority}{u.AbsolutePath}";           // drops query + fragment
        return string.Equals(norm, expected, StringComparison.OrdinalIgnoreCase);
    }
}
