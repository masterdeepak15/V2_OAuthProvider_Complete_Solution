using Microsoft.EntityFrameworkCore;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;
using OAuthProviderV2.Services.Connect;

namespace OAuthProviderV2.Services.OrgSignIn;

public sealed record GroupRow(string Group, string Name, string? ClientId, bool Enabled, bool HasSecret, bool IsDevice);

/// <summary>
/// Settings an organization admin controls for their own app (sign-up policy, Google sign-in, broker credentials)
/// and the entitlements only the super admin controls. Callers pass the org of the signed-in admin, never a value
/// taken from the request, and every write re-checks the entitlement so a page bug cannot bypass it.
/// </summary>
public sealed class OrgSignInService
{
    private readonly ApplicationDbContext _db;
    private readonly ConnectCrypto _crypto;

    public OrgSignInService(ApplicationDbContext db, ConnectCrypto crypto) { _db = db; _crypto = crypto; }

    public Task<Organization?> GetAsync(int orgId) =>
        _db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == orgId);

    // ── org admin: sign-up policy + Google ───────────────────────────────────
    public async Task<string?> SavePolicyAsync(int orgId, string mode, string? domains, bool googleEnabled)
    {
        var org = await _db.Organizations.FirstOrDefaultAsync(o => o.Id == orgId);
        if (org is not { IsActive: true, IsBlocked: false }) return "Organization not available.";
        if (!SignupModes.IsValid(mode)) return "Choose a valid sign-up mode.";
        if (googleEnabled && !org.FederatedLoginEnabled)
            return "Google sign-in is not enabled for your organization. Ask the platform administrator.";

        string? normalized = null;
        if (mode == SignupModes.AllowedDomains)
        {
            if (!SignupPolicy.TryParseDomains(domains, out var list, out var err)) return err;
            if (list.Count == 0) return "Enter at least one allowed email domain.";
            normalized = string.Join(",", list);
        }
        org.SignupMode = mode;
        org.AllowedEmailDomains = normalized;
        org.GoogleLoginEnabled = googleEnabled;
        org.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();
        return null;
    }

    // ── org admin: provider credentials for their own broker ─────────────────
    private async Task<bool> BrokerEntitledAsync(int orgId) =>
        await _db.Organizations.AsNoTracking().AnyAsync(o => o.Id == orgId && o.IsActive && !o.IsBlocked && o.BrokerEnabled);

    public async Task<List<GroupRow>> GroupsAsync(int orgId)
    {
        if (orgId == 0 || !await BrokerEntitledAsync(orgId)) return new List<GroupRow>();
        var settings = await _db.ConnectGroupSettings.AsNoTracking().Where(s => s.OrganizationId == orgId).ToDictionaryAsync(s => s.Group);
        return ConnectCatalog.GroupsFor(orgId).Select(g =>
        {
            settings.TryGetValue(g, out var s);
            var device = ConnectCatalog.ForOrg(orgId).Any(p => p.Group == g && p.Kind == ProviderKind.Device);
            return new GroupRow(g, ConnectCatalog.GroupName(g), s?.ClientId, s?.Enabled ?? true, !string.IsNullOrEmpty(s?.EncryptedSecret), device);
        }).ToList();
    }

    public async Task<string?> SaveGroupAsync(int orgId, string group, string? clientId, string? newSecret, bool enabled)
    {
        if (orgId == 0 || !await BrokerEntitledAsync(orgId)) return "Connections are not enabled for your organization.";
        if (!ConnectCatalog.GroupsFor(orgId).Contains(group)) return "Unknown provider group.";   // an org can only touch groups it can see
        clientId = clientId?.Trim();
        newSecret = string.IsNullOrWhiteSpace(newSecret) ? null : newSecret.Trim();
        if (clientId is { Length: > 300 } || (clientId?.Any(char.IsControl) ?? false)) return "Client ID is invalid.";
        if (newSecret is { Length: > 500 } || (newSecret?.Any(char.IsControl) ?? false)) return "Client secret is invalid.";

        var rec = await _db.ConnectGroupSettings.FindAsync(orgId, group);
        if (rec == null) { rec = new ConnectGroupSetting { OrganizationId = orgId, Group = group }; _db.ConnectGroupSettings.Add(rec); }
        rec.ClientId = clientId;
        rec.Enabled = enabled;
        if (newSecret != null) rec.EncryptedSecret = _crypto.Encrypt(newSecret, ConnectService.SecretContext(orgId, group));
        rec.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();
        return null;
    }

    // ── super admin: entitlements ────────────────────────────────────────────
    public async Task<string?> SetEntitlementsAsync(int orgId, bool broker, bool customProviders, bool federatedLogin)
    {
        var org = await _db.Organizations.FirstOrDefaultAsync(o => o.Id == orgId);
        if (org == null) return "Organization not found.";
        org.BrokerEnabled = broker;
        org.CustomProvidersEnabled = customProviders;
        org.FederatedLoginEnabled = federatedLogin;
        if (!federatedLogin) org.GoogleLoginEnabled = false;      // revoking the entitlement also switches the feature off
        org.UpdatedAt = DateTime.UtcNow;
        _db.AuditLogs.Add(new AuditLog
        {
            OrganizationId = orgId, EventType = "EntitlementsChanged", EventCategory = "admin", Success = true,
            FailureReason = null,
        });
        await _db.SaveChangesAsync();
        await ConnectCustomProviderService.ReloadAsync(_db);       // providers of a de-entitled org disappear at once
        return null;
    }
}
