using System.Net;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;

namespace OAuthProviderV2.Services.Connect;

public static class ConnectCustomValidator
{
    private static readonly Regex Slug = new("^[a-z0-9][a-z0-9-]{1,39}$", RegexOptions.Compiled);
    private static readonly Regex ParamName = new("^[A-Za-z0-9_.-]{1,40}$", RegexOptions.Compiled);
    private static readonly string[] Reserved =
        { "response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "scope", "user_scope" };
    private static readonly string[] PrivateSuffixes = { ".local", ".internal", ".localhost", ".lan", ".home.arpa", ".corp", ".intranet" };

    /// <returns>null when valid, otherwise a human-readable reason.</returns>
    public static string? Validate(ConnectCustomProvider p)
    {
        if (!Slug.IsMatch(p.Id ?? "")) return "Id must be 2-40 chars: lowercase letters, digits, dashes.";
        if (ConnectCatalog.BuiltIn.Any(b => b.Id == p.Id)) return "That id is a built-in provider.";
        // An org's provider must not shadow one the platform offers (the org would otherwise capture that id for its users).
        if (p.OrganizationId != 0 && ConnectCatalog.All.Any(b => b.Id == p.Id)) return "That id is already used by a platform provider.";
        if (!Slug.IsMatch(p.Group ?? "")) return "Group must be 2-40 chars: lowercase letters, digits, dashes.";
        if (string.IsNullOrWhiteSpace(p.Name) || p.Name.Length > 60) return "Name is required (max 60 chars).";

        var builtInHosts = ConnectCatalog.BuiltIn.Where(b => b.Group == p.Group)
            .SelectMany(b => new[] { b.AuthorizeUrl, b.TokenUrl, b.RevokeUrl })
            .Where(u => u != null).Select(u => new Uri(u!).Host).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var (label, url, required) in new[]
                 { ("Authorize URL", p.AuthorizeUrl, true), ("Token URL", p.TokenUrl, true), ("Revoke URL", p.RevokeUrl, false) })
        {
            if (string.IsNullOrWhiteSpace(url)) { if (required) return $"{label} is required."; continue; }
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps
                || !string.IsNullOrEmpty(u.UserInfo) || !string.IsNullOrEmpty(u.Fragment) || url.Length > 500)
                return $"{label} must be an absolute https URL without credentials or fragment.";
            if (!IsPublicHostName(u.DnsSafeHost)) return $"{label}: host must be a public DNS name (no IPs, localhost or internal names).";
            // Sharing a built-in group shares its secret: only that service's own hosts may receive it.
            if (builtInHosts.Count > 0 && !builtInHosts.Contains(u.Host))
                return $"{label}: group '{p.Group}' is a built-in group, so its hosts are limited to {string.Join(", ", builtInHosts)}.";
        }

        if (p.Scopes is { Length: > 1000 } || (p.Scopes?.Any(char.IsControl) ?? false)) return "Scopes are too long or contain control characters.";
        if (!ParamName.IsMatch(p.ScopeParam ?? "")) return "Scope parameter name is invalid.";
        if (p.ScopeSeparator != " " && p.ScopeSeparator != ",") return "Scope separator must be a space or a comma.";

        var extras = ParseExtras(p.ExtraAuthorizeParams, out var extraErr);
        if (extraErr != null) return extraErr;
        if (extras.Length > 10) return "At most 10 extra authorize parameters.";
        return null;
    }

    public static bool IsPublicHostName(string host)
    {
        host = host.ToLowerInvariant().TrimEnd('.');
        if (!host.Contains('.') || host == "localhost" || IPAddress.TryParse(host, out _)) return false;
        return !PrivateSuffixes.Any(host.EndsWith) && host.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.');
    }

    public static (string Key, string Value)[] ParseExtras(string? raw, out string? error)
    {
        error = null;
        var list = new List<(string, string)>();
        foreach (var pair in (raw ?? "").Split('&', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var i = pair.IndexOf('=');
            if (i <= 0) { error = $"Extra parameter '{pair}' must look like key=value."; return Array.Empty<(string, string)>(); }
            var k = pair[..i]; var v = Uri.UnescapeDataString(pair[(i + 1)..]);
            if (!ParamName.IsMatch(k) || Reserved.Contains(k, StringComparer.OrdinalIgnoreCase) || v.Length > 200 || v.Any(char.IsControl))
            { error = $"Extra parameter '{k}' is not allowed."; return Array.Empty<(string, string)>(); }
            list.Add((k, v));
        }
        return list.ToArray();
    }

    public static ConnectProvider ToProvider(ConnectCustomProvider p) => new(
        p.Id, p.Name, p.Group, ProviderKind.Relay, p.AuthorizeUrl, p.TokenUrl,
        string.IsNullOrWhiteSpace(p.RevokeUrl) ? null : p.RevokeUrl,
        p.Scopes ?? "", p.ScopeParam, p.ScopeSeparator, ParseExtras(p.ExtraAuthorizeParams, out _), p.TokenBasicAuth);
}

/// <summary>
/// CRUD for custom providers; keeps the live catalog in sync. <c>orgId</c> 0 is the super admin's platform list.
/// Callers must pass the org of the authenticated admin, never a value taken from the request.
/// </summary>
public sealed class ConnectCustomProviderService
{
    public const int MaxPerOrg = 10;

    private readonly ApplicationDbContext _db;
    public ConnectCustomProviderService(ApplicationDbContext db) => _db = db;

    public Task<List<ConnectCustomProvider>> ListAsync(int orgId = 0) =>
        _db.ConnectCustomProviders.AsNoTracking().Where(p => p.OrganizationId == orgId).OrderBy(p => p.Id).ToListAsync();

    public async Task<string?> SaveAsync(ConnectCustomProvider input, int orgId = 0)
    {
        if (orgId != 0)
        {
            var org = await _db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == orgId);
            if (org is not { IsActive: true, IsBlocked: false, BrokerEnabled: true, CustomProvidersEnabled: true })
                return "Custom providers are not enabled for this organization.";
        }
        input.OrganizationId = orgId;
        input.Id = (input.Id ?? "").Trim().ToLowerInvariant();
        input.Group = (input.Group ?? "").Trim().ToLowerInvariant();
        input.Name = (input.Name ?? "").Trim();
        input.AuthorizeUrl = (input.AuthorizeUrl ?? "").Trim();
        input.TokenUrl = (input.TokenUrl ?? "").Trim();
        input.RevokeUrl = string.IsNullOrWhiteSpace(input.RevokeUrl) ? null : input.RevokeUrl.Trim();
        input.Scopes = string.Join(' ', (input.Scopes ?? "").Split(new[] { ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries));
        input.ScopeParam = string.IsNullOrWhiteSpace(input.ScopeParam) ? "scope" : input.ScopeParam.Trim();

        var err = ConnectCustomValidator.Validate(input);
        if (err != null) return err;

        var rec = await _db.ConnectCustomProviders.FindAsync(orgId, input.Id);
        if (rec == null)
        {
            if (orgId != 0 && await _db.ConnectCustomProviders.CountAsync(p => p.OrganizationId == orgId) >= MaxPerOrg)
                return $"At most {MaxPerOrg} custom providers per organization.";
            rec = new ConnectCustomProvider { OrganizationId = orgId, Id = input.Id };
            _db.ConnectCustomProviders.Add(rec);
        }
        rec.Name = input.Name; rec.Group = input.Group; rec.AuthorizeUrl = input.AuthorizeUrl; rec.TokenUrl = input.TokenUrl;
        rec.RevokeUrl = input.RevokeUrl; rec.Scopes = input.Scopes; rec.ScopeParam = input.ScopeParam;
        rec.ScopeSeparator = input.ScopeSeparator; rec.ExtraAuthorizeParams = input.ExtraAuthorizeParams?.Trim();
        rec.TokenBasicAuth = input.TokenBasicAuth; rec.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();
        await ReloadAsync(_db);
        return null;
    }

    public async Task DeleteAsync(string id, int orgId = 0)
    {
        await _db.ConnectCustomProviders.Where(p => p.OrganizationId == orgId && p.Id == id).ExecuteDeleteAsync();
        await ReloadAsync(_db);
    }

    public static async Task ReloadAsync(ApplicationDbContext db)
    {
        // Only providers of organizations that are still entitled are served; revoking the entitlement hides them at once.
        var entitled = await db.Organizations.AsNoTracking()
            .Where(o => o.IsActive && !o.IsBlocked && o.BrokerEnabled && o.CustomProvidersEnabled)
            .Select(o => o.Id).ToListAsync();
        var rows = (await db.ConnectCustomProviders.AsNoTracking().ToListAsync())
            .Where(r => r.OrganizationId == 0 || entitled.Contains(r.OrganizationId));
        // a row that no longer validates (e.g. edited in the DB by hand) is ignored, never served
        ConnectCatalog.ReplaceCustom(rows.Where(r => ConnectCustomValidator.Validate(r) == null)
            .Select(r => (r.OrganizationId, ConnectCustomValidator.ToProvider(r))));
    }
}
