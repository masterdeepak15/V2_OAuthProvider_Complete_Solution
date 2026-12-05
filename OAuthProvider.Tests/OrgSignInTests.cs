using Xunit;
using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;
using OAuthProviderV2.Services;
using OAuthProviderV2.Services.Connect;
using OAuthProviderV2.Services.OrgSignIn;

namespace OAuthProvider.Tests;

/// <summary>Sign-up policy + "Continue with Google" for an organization's own app, and the settings behind it.</summary>
[Collection("app")]
public class OrgSignInTests : IAsyncLifetime
{
    private readonly BrokerFactory _f;
    private readonly HttpClient _c;

    public OrgSignInTests(BrokerFactory f)
    {
        _f = f;
        _c = f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    public async Task InitializeAsync()
    {
        await _f.ResetBroker();
        ConnectCatalog.ReplaceCustom(Array.Empty<(int, ConnectProvider)>());
    }
    public Task DisposeAsync() => Task.CompletedTask;

    // ── fixtures ─────────────────────────────────────────────────────────────
    private sealed record App(int OrgId, int ProjectId, string ClientId);

    private async Task<App> SeedApp(bool federated = true, bool google = true, string mode = SignupModes.Open,
        string? domains = null, int maxUsers = 50, bool blocked = false, bool broker = false, bool custom = false)
    {
        var n = Guid.NewGuid().ToString("N")[..10];
        return await _f.WithDb(async (db, _) =>
        {
            var org = new Organization
            {
                Name = "o" + n, Slug = "org-" + n, AdminEmail = $"a{n}@x.test", MaxUsers = maxUsers, IsBlocked = blocked,
                FederatedLoginEnabled = federated, GoogleLoginEnabled = google, SignupMode = mode, AllowedEmailDomains = domains,
                BrokerEnabled = broker, CustomProvidersEnabled = custom,
            };
            db.Organizations.Add(org);
            await db.SaveChangesAsync();
            var project = new Project { OrganizationId = org.Id, Name = "p" };
            db.Projects.Add(project);
            await db.SaveChangesAsync();
            db.OAuthClients.Add(new OAuthClient { ProjectId = project.Id, OrganizationId = org.Id, ClientId = "cl_" + n, Name = "c", ClientSecretHash = "x" });
            await db.SaveChangesAsync();
            return new App(org.Id, project.Id, "cl_" + n);
        });
    }

    private static string Email() => $"p{Guid.NewGuid():N}"[..14] + "@ex.test";
    private static string ReturnUrl(App a) => $"/authorize?client_id={a.ClientId}&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb";

    private async Task<ExternalResult> GoogleSignIn(App app, string sub, string? email, bool verified = true)
    {
        using var scope = _f.Services.CreateScope();
        var fed = scope.ServiceProvider.GetRequiredService<FederatedLoginService>();
        var client = await fed.ClientFromReturnUrlAsync(ReturnUrl(app));
        return await fed.SignInAsync(new ExternalIdentity("Google", sub, email, verified, "Ann", "Lee"), client!);
    }

    private async Task<string> SeedUser(int? orgId, string email, bool verified, string? role = "OrgUser", string? password = "Temp#Pass123x")
    {
        using var scope = _f.Services.CreateScope();
        var um = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var u = new ApplicationUser { UserName = email, Email = email, OrganizationId = orgId, IsEmailVerified = verified, EmailConfirmed = verified,
            EmailVerificationToken = verified ? null : "invite-token", EmailVerificationTokenExpiry = verified ? null : DateTime.UtcNow.AddHours(48) };
        var r = password == null ? await um.CreateAsync(u) : await um.CreateAsync(u, password);
        Assert.True(r.Succeeded, string.Join(";", r.Errors.Select(e => e.Description)));
        if (role != null) await um.AddToRoleAsync(u, role);
        return u.Id;
    }

    // 1 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Open_signup_creates_a_member_who_can_actually_use_the_app()
    {
        var app = await SeedApp(mode: SignupModes.Open);
        var email = Email();
        var res = await GoogleSignIn(app, "sub-1", email);

        Assert.True(res.Ok, res.Denied); Assert.True(res.Created);
        using var scope = _f.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var um = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = (await um.FindByEmailAsync(email))!;
        Assert.Equal(app.OrgId, user.OrganizationId);
        Assert.True(user.IsEmailVerified && user.EmailConfirmed && user.IsActive);
        Assert.False(user.MustChangePassword);
        Assert.False(await um.HasPasswordAsync(user));                       // Google-only: nothing to guess or reset
        Assert.True(await um.IsInRoleAsync(user, "OrgUser"));
        Assert.Single(await um.GetLoginsAsync(user));
        Assert.True(await db.OrganizationUsers.AnyAsync(m => m.UserId == user.Id && m.OrganizationId == app.OrgId && m.IsActive));
        Assert.True(await db.ProjectUsers.AnyAsync(m => m.UserId == user.Id && m.ProjectId == app.ProjectId));

        // the real gate /authorize uses: they can use this app straight away
        var client = await db.OAuthClients.FirstAsync(c => c.ClientId == app.ClientId);
        Assert.True(await scope.ServiceProvider.GetRequiredService<IOAuthService>().UserCanAccessClientAsync(user.Id, client));
    }

    // 2 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Invite_only_does_not_create_accounts_for_strangers()
    {
        var app = await SeedApp(mode: SignupModes.InviteOnly);
        var email = Email();
        var res = await GoogleSignIn(app, "sub-2", email);
        Assert.False(res.Ok);
        Assert.Contains("invitation", res.Denied);
        using var scope = _f.Services.CreateScope();
        Assert.Null(await scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByEmailAsync(email));
    }

    // 3 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Allowed_domains_means_exactly_those_domains()
    {
        var app = await SeedApp(mode: SignupModes.AllowedDomains, domains: "acme.com,partner.org");
        Assert.True((await GoogleSignIn(app, "s-a", $"{Guid.NewGuid():N}"[..8] + "@acme.com")).Ok);
        Assert.True((await GoogleSignIn(app, "s-b", $"{Guid.NewGuid():N}"[..8] + "@PARTNER.org")).Ok);
        Assert.False((await GoogleSignIn(app, "s-c", $"{Guid.NewGuid():N}"[..8] + "@evil.com")).Ok);
        Assert.False((await GoogleSignIn(app, "s-d", $"{Guid.NewGuid():N}"[..8] + "@mail.acme.com")).Ok);       // sub-domain is not implied
        Assert.False((await GoogleSignIn(app, "s-e", $"{Guid.NewGuid():N}"[..8] + "@acme.com.evil.io")).Ok);
        Assert.False((await GoogleSignIn(app, "s-f", "x@acme.com@evil.com")).Ok);                              // malformed
    }

    // 4 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task An_unverified_google_email_is_never_accepted()
    {
        var app = await SeedApp();
        Assert.False((await GoogleSignIn(app, "sub-4", Email(), verified: false)).Ok);
        Assert.False((await GoogleSignIn(app, "sub-4", null)).Ok);
        Assert.False((await GoogleSignIn(app, "", Email())).Ok);
    }

    // 5 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Google_needs_the_entitlement_the_orgs_switch_and_an_unblocked_org()
    {
        Assert.False((await GoogleSignIn(await SeedApp(federated: false), "s1", Email())).Ok);   // not granted by super admin
        Assert.False((await GoogleSignIn(await SeedApp(google: false), "s2", Email())).Ok);      // org admin has not switched it on
        Assert.False((await GoogleSignIn(await SeedApp(blocked: true), "s3", Email())).Ok);      // suspended org
    }

    // 6 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task An_invited_user_is_linked_and_their_old_password_is_removed()
    {
        var app = await SeedApp(mode: SignupModes.InviteOnly);                 // invites work even when strangers are refused
        var email = Email();
        var id = await SeedUser(app.OrgId, email, verified: false);
        string? stamp;
        using (var s = _f.Services.CreateScope())
            stamp = (await s.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByIdAsync(id))!.SecurityStamp;

        var res = await GoogleSignIn(app, "sub-6", email);
        Assert.True(res.Ok, res.Denied); Assert.False(res.Created);

        using var scope = _f.Services.CreateScope();
        var um = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var u = (await um.FindByIdAsync(id))!;
        Assert.True(u.IsEmailVerified && u.EmailConfirmed);
        Assert.Null(u.EmailVerificationToken);                                  // the invite link no longer works
        Assert.False(await um.HasPasswordAsync(u));                             // whoever set the old password is locked out
        Assert.NotEqual(stamp, u.SecurityStamp);                                // and their sessions are invalidated
        Assert.Single(await um.GetLoginsAsync(u));

        // next time the Google account itself is recognised: same user, no duplicate
        var again = await GoogleSignIn(app, "sub-6", "changed-address@ex.test");
        Assert.True(again.Ok); Assert.Equal(id, again.User!.Id);
    }

    // 7 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Never_linked_into_another_org_or_the_platform_admin()
    {
        var app = await SeedApp();
        var other = await SeedApp();
        var bEmail = Email(); var adminEmail = Email();
        var bId = await SeedUser(other.OrgId, bEmail, verified: false);
        var adminId = await SeedUser(null, adminEmail, verified: true, role: "SuperAdmin");

        Assert.False((await GoogleSignIn(app, "s-x", bEmail)).Ok);
        Assert.False((await GoogleSignIn(app, "s-y", adminEmail)).Ok);

        using var scope = _f.Services.CreateScope();
        var um = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        foreach (var id in new[] { bId, adminId })
        {
            var u = (await um.FindByIdAsync(id))!;
            Assert.Empty(await um.GetLoginsAsync(u));
            Assert.True(await um.HasPasswordAsync(u));                            // untouched
        }
        Assert.False((await um.FindByIdAsync(bId))!.IsEmailVerified);
    }

    // 8 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task A_google_account_linked_in_one_org_cannot_enter_another_org()
    {
        var a = await SeedApp();
        var b = await SeedApp();
        Assert.True((await GoogleSignIn(a, "sub-shared", Email())).Ok);
        Assert.False((await GoogleSignIn(b, "sub-shared", Email())).Ok);
    }

    // 9 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task The_orgs_user_limit_is_enforced_on_open_signup()
    {
        var app = await SeedApp(maxUsers: 1);
        Assert.True((await GoogleSignIn(app, "u1", Email())).Ok);
        var res = await GoogleSignIn(app, "u2", Email());
        Assert.False(res.Ok); Assert.Contains("limit", res.Denied);
    }

    // 10 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task A_disabled_account_cannot_come_back_through_google()
    {
        var app = await SeedApp();
        var email = Email();
        var first = await GoogleSignIn(app, "sub-10", email);
        Assert.True(first.Ok);
        using (var s = _f.Services.CreateScope())
        {
            var um = s.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var u = (await um.FindByIdAsync(first.User!.Id))!; u.IsActive = false; await um.UpdateAsync(u);
        }
        Assert.False((await GoogleSignIn(app, "sub-10", email)).Ok);              // by Google account
        Assert.False((await GoogleSignIn(app, "other-sub", email)).Ok);           // by email
    }

    // 11 ──────────────────────────────────────────────────────────────────────
    [Theory]
    [InlineData("acme.com", true)]
    [InlineData("@Acme.COM; partner.org", true)]
    [InlineData("a.com, a.com", true)]
    [InlineData("", true)]
    [InlineData("localhost", false)]
    [InlineData("-bad.com", false)]
    [InlineData("a b.com c", false)]
    [InlineData("exa_mple.com", false)]
    public void Domain_list_parsing(string raw, bool valid)
    {
        Assert.Equal(valid, SignupPolicy.TryParseDomains(raw, out _, out _));
    }

    // 12 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Policy_validation_and_entitlement_rules()
    {
        var plain = await SeedApp(federated: false, google: false, mode: SignupModes.InviteOnly);
        var ent = await SeedApp(federated: true, google: false, mode: SignupModes.InviteOnly);
        using var scope = _f.Services.CreateScope();
        var svc = scope.ServiceProvider.GetRequiredService<OrgSignInService>();

        Assert.Contains("platform administrator", await svc.SavePolicyAsync(plain.OrgId, SignupModes.Open, null, googleEnabled: true));
        Assert.Contains("valid sign-up mode", await svc.SavePolicyAsync(ent.OrgId, "Everyone", null, false));
        Assert.Contains("at least one", await svc.SavePolicyAsync(ent.OrgId, SignupModes.AllowedDomains, " ", false));
        Assert.Contains("not a valid domain", await svc.SavePolicyAsync(ent.OrgId, SignupModes.AllowedDomains, "nope", false));
        Assert.Null(await svc.SavePolicyAsync(ent.OrgId, SignupModes.AllowedDomains, "@Acme.com ; PARTNER.org", true));
        var saved = await svc.GetAsync(ent.OrgId);
        Assert.Equal("acme.com,partner.org", saved!.AllowedEmailDomains);
        Assert.True(saved.GoogleLoginEnabled);
        Assert.Equal("InviteOnly", (await svc.GetAsync(plain.OrgId))!.SignupMode);   // the failed attempts changed nothing
    }

    // 13 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Org_admin_credentials_are_entitled_scoped_encrypted_and_write_only()
    {
        var off = await SeedApp(broker: false);
        var on = await SeedApp(broker: true);
        using var scope = _f.Services.CreateScope();
        var svc = scope.ServiceProvider.GetRequiredService<OrgSignInService>();

        Assert.Contains("not enabled", await svc.SaveGroupAsync(off.OrgId, "google", "cid", "secret", true));
        Assert.Contains("not enabled", await svc.SaveGroupAsync(0, "google", "cid", "secret", true));    // 0 is the platform, never via this path
        Assert.Contains("Unknown", await svc.SaveGroupAsync(on.OrgId, "no-such-group", "cid", "secret", true));
        Assert.Null(await svc.SaveGroupAsync(on.OrgId, "google", "my-client-id", "my-secret-ABC", true));

        var row = (await svc.GroupsAsync(on.OrgId)).Single(g => g.Group == "google");
        Assert.Equal("my-client-id", row.ClientId); Assert.True(row.HasSecret);
        Assert.Empty(await svc.GroupsAsync(off.OrgId));

        await _f.WithDb(async (db, crypto) =>
        {
            var rec = await db.ConnectGroupSettings.FindAsync(on.OrgId, "google");
            Assert.DoesNotContain("my-secret-ABC", rec!.EncryptedSecret);                                 // stored encrypted
            Assert.Equal("my-secret-ABC", crypto.Decrypt(rec.EncryptedSecret!, ConnectService.SecretContext(on.OrgId, "google")));
            Assert.Null(crypto.Decrypt(rec.EncryptedSecret!, ConnectService.SecretContext(on.OrgId + 1, "google")));   // not usable as another org's
            Assert.Null(await db.ConnectGroupSettings.FindAsync(0, "google"));                            // platform row untouched
            return 0;
        });

        // saving again without a secret keeps the stored one
        Assert.Null(await svc.SaveGroupAsync(on.OrgId, "google", "renamed-id", "", true));
        Assert.True((await svc.GroupsAsync(on.OrgId)).Single(g => g.Group == "google").HasSecret);
    }

    // 14 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task An_org_admin_cannot_edit_another_orgs_custom_provider_group()
    {
        var a = await SeedApp(broker: true, custom: true);
        var b = await SeedApp(broker: true, custom: true);
        await _f.WithDb(async (db, _) =>
        {
            Assert.Null(await new ConnectCustomProviderService(db).SaveAsync(new ConnectCustomProvider
            {
                Id = "a-idp", Name = "A", Group = "a-idp", AuthorizeUrl = "https://idp.a-test.com/auth", TokenUrl = "https://idp.a-test.com/token",
                ScopeParam = "scope", ScopeSeparator = " ",
            }, a.OrgId));
            return 0;
        });
        using var scope = _f.Services.CreateScope();
        var svc = scope.ServiceProvider.GetRequiredService<OrgSignInService>();
        Assert.Contains(await svc.GroupsAsync(a.OrgId), g => g.Group == "a-idp");
        Assert.DoesNotContain(await svc.GroupsAsync(b.OrgId), g => g.Group == "a-idp");
        Assert.Contains("Unknown", await svc.SaveGroupAsync(b.OrgId, "a-idp", "x", "y", true));
    }

    // 15 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Revoking_entitlements_switches_the_features_off_at_once()
    {
        var app = await SeedApp(broker: true, custom: true, google: true, mode: SignupModes.Open);
        using (var s = _f.Services.CreateScope())
        {
            var svc = s.ServiceProvider.GetRequiredService<OrgSignInService>();
            Assert.Null(await svc.SaveGroupAsync(app.OrgId, "google", "cid", "sec", true));
            Assert.Null(await new ConnectCustomProviderService(s.ServiceProvider.GetRequiredService<ApplicationDbContext>()).SaveAsync(new ConnectCustomProvider
            {
                Id = "tmp-idp", Name = "T", Group = "tmp-idp", AuthorizeUrl = "https://idp.t-test.com/a", TokenUrl = "https://idp.t-test.com/t", ScopeParam = "scope", ScopeSeparator = " ",
            }, app.OrgId));
            Assert.NotNull(ConnectCatalog.Find("tmp-idp", app.OrgId));

            Assert.Null(await svc.SetEntitlementsAsync(app.OrgId, broker: true, customProviders: false, federatedLogin: false));
            var org = (await svc.GetAsync(app.OrgId))!;
            Assert.False(org.GoogleLoginEnabled);                                  // revoking Google also switches the org's choice off
            Assert.Null(ConnectCatalog.Find("tmp-idp", app.OrgId));                // custom provider gone immediately
            Assert.Equal("Organization not found.", await svc.SetEntitlementsAsync(int.MaxValue, true, true, true));
        }
        Assert.False((await GoogleSignIn(app, "sub-15", Email())).Ok);

        var audit = await _f.WithDb((db, _) => db.AuditLogs.AsNoTracking().Where(a => a.OrganizationId == app.OrgId && a.EventType == "EntitlementsChanged").CountAsync());
        Assert.Equal(1, audit);
    }

    // 16 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task The_login_page_offers_google_only_to_the_right_app()
    {
        var on = await SeedApp();
        var noEnt = await SeedApp(federated: false);
        var offByAdmin = await SeedApp(google: false);

        async Task<string> Page(string? returnUrl) =>
            await (await _c.GetAsync("/Account/Login" + (returnUrl == null ? "" : "?ReturnUrl=" + Uri.EscapeDataString(returnUrl)))).Content.ReadAsStringAsync();

        Assert.Contains("Continue with Google", await Page(ReturnUrl(on)));
        Assert.DoesNotContain("Continue with Google", await Page(ReturnUrl(noEnt)));
        Assert.DoesNotContain("Continue with Google", await Page(ReturnUrl(offByAdmin)));
        Assert.DoesNotContain("Continue with Google", await Page(null));                              // plain console login
        Assert.DoesNotContain("Continue with Google", await Page("/authorize?client_id=does-not-exist"));
        Assert.DoesNotContain("Continue with Google", await Page("https://evil.example/authorize?client_id=" + on.ClientId));
    }

    // 16b ─────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task A_failed_or_cancelled_google_callback_returns_to_login_instead_of_a_500()
    {
        // no state / no correlation cookie: what a stale or replayed callback looks like
        var res = await _c.GetAsync("/signin-google?code=x&state=bogus");
        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        Assert.StartsWith("/Account/Login", res.Headers.Location!.OriginalString);

        // user pressed Cancel at Google
        var denied = await _c.GetAsync("/signin-google?error=access_denied&state=bogus");
        Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
        Assert.StartsWith("/Account/Login", denied.Headers.Location!.OriginalString);

        // and the login page's own callback shows a message for it
        var app = await SeedApp();
        var page = await (await _c.GetAsync($"/Account/Login?handler=GoogleCallback&returnUrl={Uri.EscapeDataString(ReturnUrl(app))}&remoteError=1")).Content.ReadAsStringAsync();
        Assert.Contains("cancelled or the link expired", page);
    }

    // 17 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Starting_google_sign_in_redirects_to_google_with_pkce_and_minimal_scopes()
    {
        var on = await SeedApp();
        var noEnt = await SeedApp(federated: false);

        async Task<HttpResponseMessage> StartGoogle(App app)
        {
            var page = await (await _c.GetAsync("/Account/Login?ReturnUrl=" + Uri.EscapeDataString(ReturnUrl(app)))).Content.ReadAsStringAsync();
            var token = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
            Assert.NotEmpty(token);
            return await _c.PostAsync("/Account/Login?handler=Google", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["ReturnUrl"] = ReturnUrl(app), ["__RequestVerificationToken"] = token }));
        }

        var res = await StartGoogle(on);
        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        var loc = res.Headers.Location!;
        Assert.Equal("accounts.google.com", loc.Host);
        var q = System.Web.HttpUtility.ParseQueryString(loc.Query);
        Assert.Equal("test-google-id.apps.googleusercontent.com", q["client_id"]);
        Assert.Equal("S256", q["code_challenge_method"]); Assert.NotEmpty(q["code_challenge"]!);
        Assert.Equal("openid email profile", q["scope"]);
        Assert.EndsWith("/signin-google", q["redirect_uri"]);
        Assert.NotEmpty(q["state"]!);

        // an app whose org is not entitled is bounced back to the login page, never to Google
        var refused = await StartGoogle(noEnt);
        Assert.Equal(HttpStatusCode.Redirect, refused.StatusCode);
        Assert.StartsWith("/Account/Login", refused.Headers.Location!.OriginalString);
    }
}
