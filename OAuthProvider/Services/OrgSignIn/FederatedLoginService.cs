using System.Web;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;

namespace OAuthProviderV2.Services.OrgSignIn;

/// <summary>What the external provider told us, after the provider's own signature/state checks.</summary>
public sealed record ExternalIdentity(string Provider, string Subject, string? Email, bool EmailVerified, string? GivenName, string? FamilyName);

public sealed record ExternalResult(ApplicationUser? User, string? Denied, bool Created = false)
{
    public bool Ok => User != null;
    public static ExternalResult Deny(string why) => new(null, why);
}

/// <summary>
/// "Continue with Google" for an organization's own app. The organization is derived from the OAuth client the
/// user is signing in to, never from anything the browser can choose, so one org's policy can't be used to
/// get into another org.
/// </summary>
public sealed class FederatedLoginService
{
    public const string Google = "Google";

    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _users;
    private readonly IConfiguration _cfg;

    public FederatedLoginService(ApplicationDbContext db, UserManager<ApplicationUser> users, IConfiguration cfg)
    { _db = db; _users = users; _cfg = cfg; }

    /// <summary>The platform's shared Google app (option A): set once by the super admin in configuration.</summary>
    public bool PlatformGoogleConfigured =>
        !string.IsNullOrWhiteSpace(_cfg["GoogleLogin:ClientId"]) && !string.IsNullOrWhiteSpace(_cfg["GoogleLogin:ClientSecret"]);

    /// <summary>The client being signed in to, from the local "/authorize?client_id=..." return URL; null otherwise.</summary>
    public async Task<OAuthClient?> ClientFromReturnUrlAsync(string? returnUrl)
    {
        if (string.IsNullOrEmpty(returnUrl) || returnUrl.Length > 4000 || !returnUrl.StartsWith("/authorize?", StringComparison.Ordinal))
            return null;
        var clientId = HttpUtility.ParseQueryString(returnUrl[(returnUrl.IndexOf('?') + 1)..])["client_id"];
        if (string.IsNullOrEmpty(clientId) || clientId.Length > 200) return null;
        return await _db.OAuthClients.AsNoTracking().FirstOrDefaultAsync(c => c.ClientId == clientId && c.IsEnabled);
    }

    private static bool OrgAllowsGoogle(Organization? o) =>
        o is { IsActive: true, IsBlocked: false, FederatedLoginEnabled: true, GoogleLoginEnabled: true };

    /// <summary>Should the login page offer Google for this return URL?</summary>
    public async Task<bool> GoogleOfferedAsync(string? returnUrl)
    {
        if (!PlatformGoogleConfigured) return false;
        var client = await ClientFromReturnUrlAsync(returnUrl);
        if (client == null) return false;
        return OrgAllowsGoogle(await _db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == client.OrganizationId));
    }

    public async Task<ExternalResult> SignInAsync(ExternalIdentity id, OAuthClient client)
    {
        const string unavailable = "Google sign-in is not available for this application.";
        var org = await _db.Organizations.FirstOrDefaultAsync(o => o.Id == client.OrganizationId);
        if (!client.IsEnabled || !OrgAllowsGoogle(org)) return ExternalResult.Deny(unavailable);

        if (string.IsNullOrWhiteSpace(id.Subject) || id.Subject.Length > 128) return ExternalResult.Deny("Google did not identify your account.");
        if (!id.EmailVerified || SignupPolicy.DomainOf(id.Email) == null) return ExternalResult.Deny("Your Google email address is not verified.");
        var email = id.Email!.Trim().ToLowerInvariant();

        // 1. Already linked to a Google account (the stable "sub", never the email alone).
        var linked = await _users.FindByLoginAsync(id.Provider, id.Subject);
        if (linked != null)
        {
            if (linked.OrganizationId != org!.Id) return ExternalResult.Deny("This Google account belongs to a different organization.");
            return linked.IsActive ? new ExternalResult(linked, null) : ExternalResult.Deny("Your account has been disabled.");
        }

        // 2. An account with this email already exists.
        var existing = await _users.FindByEmailAsync(email);
        if (existing != null)
        {
            // Never merge into the platform admin or into someone else's organization.
            if (existing.OrganizationId != org!.Id || await _users.IsInRoleAsync(existing, "SuperAdmin"))
                return ExternalResult.Deny("This email is registered with a different organization.");
            if (!existing.IsActive) return ExternalResult.Deny("Your account has been disabled.");

            if (!existing.IsEmailVerified)
            {
                // Google now proves who owns this address. Whoever created the unverified account (an invite, or
                // someone pre-registering the address) must not keep a way in, so drop its password and sessions.
                if (await _users.HasPasswordAsync(existing)) await _users.RemovePasswordAsync(existing);
                existing.IsEmailVerified = true;
                existing.EmailConfirmed = true;
                existing.EmailVerificationToken = null;
                existing.EmailVerificationTokenExpiry = null;
                await _users.UpdateAsync(existing);
                await _users.UpdateSecurityStampAsync(existing);
            }
            var add = await _users.AddLoginAsync(existing, new UserLoginInfo(id.Provider, id.Subject, id.Provider));
            return add.Succeeded ? new ExternalResult(existing, null) : ExternalResult.Deny("Could not link your Google account. Try again.");
        }

        // 3. A new person: only if the organization's policy allows it.
        if (!SignupPolicy.MayCreateAccount(org!, email))
            return ExternalResult.Deny(org!.SignupMode == SignupModes.AllowedDomains
                ? "Sign-up is limited to specific email domains. Ask your administrator."
                : "Sign-up is by invitation only. Ask your administrator to invite you.");

        if (await _db.OrganizationUsers.CountAsync(ou => ou.OrganizationId == org.Id) >= org.MaxUsers)
            return ExternalResult.Deny("This organization has reached its user limit.");

        await using var tx = await _db.Database.BeginTransactionAsync();
        var user = new ApplicationUser
        {
            UserName = email, Email = email,
            FirstName = Clip(id.GivenName), LastName = Clip(id.FamilyName),
            OrganizationId = org.Id, IsActive = true,
            EmailConfirmed = true, IsEmailVerified = true,        // Google verified it; there is no password to set
        };
        var created = await _users.CreateAsync(user);
        if (!created.Succeeded) return ExternalResult.Deny("Could not create your account. Try again.");
        await _users.AddToRoleAsync(user, "OrgUser");
        var link = await _users.AddLoginAsync(user, new UserLoginInfo(id.Provider, id.Subject, id.Provider));
        if (!link.Succeeded) return ExternalResult.Deny("Could not link your Google account. Try again.");

        _db.OrganizationUsers.Add(new OrganizationUser { OrganizationId = org.Id, UserId = user.Id, Role = "member" });
        // Without a project assignment /authorize would refuse them, so grant the app they signed in to.
        _db.ProjectUsers.Add(new ProjectUser { ProjectId = client.ProjectId, UserId = user.Id, Role = "member" });
        await _db.SaveChangesAsync();
        await tx.CommitAsync();
        return new ExternalResult(user, null, Created: true);
    }

    private static string? Clip(string? s) => string.IsNullOrWhiteSpace(s) ? null : (s.Trim().Length > 100 ? s.Trim()[..100] : s.Trim());
}
