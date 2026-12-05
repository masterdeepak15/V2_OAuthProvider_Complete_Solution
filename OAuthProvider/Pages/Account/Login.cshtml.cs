using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OAuthProviderV2.Services.OrgSignIn;
using Microsoft.EntityFrameworkCore;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;
using OAuthProviderV2.Services;
using OAuthProviderV2.Services.Audit;
using OAuthProviderV2.Services.Email;

namespace OAuthProviderV2.Pages.Account;

public class LoginModel : PageModel
{
    private readonly SignInManager<ApplicationUser>  _signIn;
    private readonly UserManager<ApplicationUser>    _userMgr;
    private readonly ApplicationDbContext            _db;
    private readonly IAuditService                   _audit;
    private readonly IEmailService                   _email;
    private readonly IAccountSessionService          _sessions;
    private readonly FederatedLoginService           _fed;

    public LoginModel(
        SignInManager<ApplicationUser> signIn,
        UserManager<ApplicationUser> userMgr,
        ApplicationDbContext db,
        IAuditService audit,
        IEmailService email,
        IAccountSessionService sessions,
        FederatedLoginService fed)
    {
        _signIn   = signIn;
        _userMgr  = userMgr;
        _db       = db;
        _audit    = audit;
        _email    = email;
        _sessions = sessions;
        _fed      = fed;
    }

    /// True when the app being signed in to belongs to an org that offers "Continue with Google".
    public bool GoogleOffered { get; set; }

    public override async Task OnPageHandlerExecutionAsync(PageHandlerExecutingContext context, PageHandlerExecutionDelegate next)
    {
        GoogleOffered = await _fed.GoogleOfferedAsync(ReturnUrl);
        await next();
    }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    /// picker | email | password
    public string ViewMode { get; set; } = "email";
    public string? Email { get; set; }
    public string? ErrorMessage { get; set; }
    public bool ShowVerificationPending { get; set; }
    public string ActiveColor { get; set; } = "#6366f1";
    public List<AccountSession> SavedAccounts { get; set; } = new();

    public void OnGet(string? mode)
    {
        SavedAccounts = _sessions.GetSessions(HttpContext);
        ViewMode = (SavedAccounts.Any() && mode != "new") ? "picker" : "email";
    }

    public async Task<IActionResult> OnPostEmailAsync(string email, string? returnUrl)
    {
        ReturnUrl = returnUrl;
        Email = email?.Trim().ToLowerInvariant();
        SavedAccounts = _sessions.GetSessions(HttpContext);
        if (string.IsNullOrEmpty(Email)) { ErrorMessage = "Enter your email."; ViewMode = "email"; return Page(); }
        var user = await _userMgr.FindByEmailAsync(Email);
        if (user == null) { ErrorMessage = "No account found with that email."; ViewMode = "email"; return Page(); }
        ActiveColor = DetermineColor(Email);
        ViewMode = "password";
        return Page();
    }

    public async Task<IActionResult> OnPostPasswordAsync(string email, string password, string? returnUrl)
    {
        ReturnUrl = returnUrl;
        Email = email?.Trim().ToLowerInvariant();
        ActiveColor = DetermineColor(Email ?? "");
        SavedAccounts = _sessions.GetSessions(HttpContext);
        var session = _audit.ParseSession(HttpContext);
        var user = await _userMgr.FindByEmailAsync(Email ?? "");
        if (user == null) { ErrorMessage = "Invalid email or password."; ViewMode = "password"; return Page(); }

        if (user.OrganizationId.HasValue)
        {
            var org = await _db.Organizations.FindAsync(user.OrganizationId.Value);
            if (org?.IsBlocked == true)
            {
                ErrorMessage = "This organization has been suspended.";
                await LogAsync(user, false, "Org blocked", session); ViewMode = "password"; return Page();
            }
        }

        if (!user.IsEmailVerified && !await _userMgr.IsInRoleAsync(user, "SuperAdmin"))
        {
            ShowVerificationPending = true;
            await LogAsync(user, false, "Email not verified", session); ViewMode = "password"; return Page();
        }

        if (!user.IsActive)
        {
            ErrorMessage = "Your account has been disabled.";
            await LogAsync(user, false, "Account inactive", session); ViewMode = "password"; return Page();
        }

        var result = await _signIn.PasswordSignInAsync(user, password, isPersistent: true, lockoutOnFailure: true);

        if (result.Succeeded)
        {
            user.LastLoginAt = DateTime.UtcNow;
            await _userMgr.UpdateAsync(user);
            await LogAsync(user, true, null, session);

            string? orgName = null;
            if (user.OrganizationId.HasValue)
            {
                var org = await _db.Organizations.FindAsync(user.OrganizationId.Value);
                orgName = org?.Name;
                _ = _email.SendLoginAlertAsync(user.OrganizationId.Value, user.Email!,
                    user.FullName ?? user.Email!, session.IpAddress ?? "unknown",
                    $"{session.Browser} {session.BrowserVersion}",
                    $"{session.OperatingSystem} {session.OsVersion}", "Unknown");
            }

            _sessions.AddOrUpdateSession(HttpContext, new AccountSession
            {
                UserId = user.Id, Email = user.Email!, FullName = user.FullName ?? "",
                OrgName = orgName ?? "Super Admin", AvatarInitials = Initials(user), IsActive = true,
            });
            _sessions.SetActiveSession(HttpContext, user.Id);

            if (user.MustChangePassword) return Redirect("/Account/ChangePassword");
            return Redirect(Url.IsLocalUrl(returnUrl) ? returnUrl! : "/");
        }

        if (result.IsLockedOut)
        {
            ErrorMessage = "Account locked. Try again in 15 minutes.";
            await LogAsync(user, false, "Locked out", session); ViewMode = "password"; return Page();
        }

        ErrorMessage = "Incorrect password.";
        await LogAsync(user, false, "Wrong password", session);
        ViewMode = "password"; return Page();
    }

    // ── Continue with Google ─────────────────────────────────────────────────
    public async Task<IActionResult> OnPostGoogleAsync(string? returnUrl)
    {
        // Offered only for an app whose organization is entitled and has switched Google on.
        if (!await _fed.GoogleOfferedAsync(returnUrl))
            return Redirect("/Account/Login?ReturnUrl=" + Uri.EscapeDataString(returnUrl ?? "/"));
        var callback = Url.Page("/Account/Login", "GoogleCallback", new { returnUrl });
        return new ChallengeResult(FederatedLoginService.Google, _signIn.ConfigureExternalAuthenticationProperties(FederatedLoginService.Google, callback));
    }

    public async Task<IActionResult> OnGetGoogleCallbackAsync(string? returnUrl, string? remoteError)
    {
        ReturnUrl = returnUrl;
        ViewMode = "email";
        SavedAccounts = _sessions.GetSessions(HttpContext);

        var info = await _signIn.GetExternalLoginInfoAsync();
        await HttpContext.SignOutAsync(IdentityConstants.ExternalScheme);      // the external cookie has done its job
        var client = await _fed.ClientFromReturnUrlAsync(returnUrl);
        if (remoteError != null || info == null || client == null)
        {
            ErrorMessage = "Google sign-in was cancelled or the link expired. Please try again.";
            return Page();
        }

        var email = info.Principal.FindFirstValue(ClaimTypes.Email);
        var verified = string.Equals(info.Principal.FindFirstValue("email_verified"), "true", StringComparison.OrdinalIgnoreCase);
        var session = _audit.ParseSession(HttpContext);
        var result = await _fed.SignInAsync(new ExternalIdentity(FederatedLoginService.Google, info.ProviderKey, email, verified,
            info.Principal.FindFirstValue(ClaimTypes.GivenName), info.Principal.FindFirstValue(ClaimTypes.Surname)), client);

        if (!result.Ok)
        {
            ErrorMessage = result.Denied;
            await LogExternalFailureAsync(email, client.OrganizationId, result.Denied, session);
            return Page();
        }

        var user = result.User!;
        if (await _userMgr.IsLockedOutAsync(user))
        {
            ErrorMessage = "Account locked. Try again in 15 minutes.";
            await LogAsync(user, false, "Locked out", session);
            return Page();
        }

        await _signIn.SignInAsync(user, isPersistent: true, authenticationMethod: FederatedLoginService.Google);
        user.LastLoginAt = DateTime.UtcNow;
        await _userMgr.UpdateAsync(user);
        await LogAsync(user, true, result.Created ? "Google sign-up" : null, session);

        var org = user.OrganizationId.HasValue ? await _db.Organizations.FindAsync(user.OrganizationId.Value) : null;
        _sessions.AddOrUpdateSession(HttpContext, new AccountSession
        {
            UserId = user.Id, Email = user.Email!, FullName = user.FullName ?? "",
            OrgName = org?.Name ?? "", AvatarInitials = Initials(user), IsActive = true,
        });
        _sessions.SetActiveSession(HttpContext, user.Id);
        return Redirect(Url.IsLocalUrl(returnUrl) ? returnUrl! : "/");
    }

    private async Task LogExternalFailureAsync(string? email, int orgId, string? reason, SessionInfo session)
    {
        _db.AuditLogs.Add(new AuditLog
        {
            OrganizationId = orgId, UserEmail = email, EventType = "LoginFailed", EventCategory = "auth",
            Success = false, FailureReason = "Google: " + reason,
            IpAddress = session.IpAddress, UserAgent = session.UserAgent, Browser = session.Browser,
            BrowserVersion = session.BrowserVersion, OperatingSystem = session.OperatingSystem, OsVersion = session.OsVersion,
            DeviceType = session.DeviceType, DeviceBrand = session.DeviceBrand,
        });
        await _db.SaveChangesAsync();
    }

    public async Task<IActionResult> OnPostSwitchAccountAsync(string switchUserId, string? returnUrl)
    {
        var acct = _sessions.GetSessions(HttpContext).FirstOrDefault(s => s.UserId == switchUserId);
        if (acct == null) return Redirect("/Account/Login");
        var user = await _userMgr.FindByIdAsync(switchUserId);
        if (user == null) { _sessions.RemoveSession(HttpContext, switchUserId); return Redirect("/Account/Login"); }
        await _signIn.SignOutAsync();
        await _signIn.SignInAsync(user, isPersistent: true);
        _sessions.SetActiveSession(HttpContext, switchUserId);
        user.LastLoginAt = DateTime.UtcNow;
        await _userMgr.UpdateAsync(user);
        return Redirect(Url.IsLocalUrl(returnUrl) ? returnUrl! : "/");
    }

    public async Task<IActionResult> OnPostSignoutAllAsync(string? returnUrl)
    {
        await _signIn.SignOutAsync();
        _sessions.ClearAll(HttpContext);
        return Redirect("/Account/Login?ReturnUrl=" + Uri.EscapeDataString(returnUrl ?? "/"));
    }

    private static string Initials(ApplicationUser u)
    {
        var f = u.FirstName?.Trim() ?? ""; var l = u.LastName?.Trim() ?? "";
        if (f.Length > 0 && l.Length > 0) return $"{f[0]}{l[0]}".ToUpper();
        if (f.Length > 0) return f[0..1].ToUpper();
        return u.Email?[0..1].ToUpper() ?? "?";
    }

    private static readonly string[] _colors =
        { "#6366f1","#8b5cf6","#ec4899","#14b8a6","#f59e0b","#10b981","#3b82f6","#ef4444" };

    private static string DetermineColor(string email) =>
        _colors[Math.Abs(email.GetHashCode()) % _colors.Length];

    private async Task LogAsync(ApplicationUser user, bool success, string? reason, SessionInfo session)
    {
        _db.AuditLogs.Add(new AuditLog
        {
            OrganizationId = user.OrganizationId, UserId = user.Id, UserEmail = user.Email,
            EventType = success ? "LoginSuccess" : "LoginFailed", EventCategory = "auth",
            Success = success, FailureReason = reason,
            IpAddress = session.IpAddress, UserAgent = session.UserAgent,
            Browser = session.Browser, BrowserVersion = session.BrowserVersion,
            OperatingSystem = session.OperatingSystem, OsVersion = session.OsVersion,
            DeviceType = session.DeviceType, DeviceBrand = session.DeviceBrand,
        });
        await _db.SaveChangesAsync();
    }
}
