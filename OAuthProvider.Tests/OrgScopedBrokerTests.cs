using Xunit;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OAuthProviderV2.Data;
using OAuthProviderV2.Models;
using OAuthProviderV2.Services.Connect;

namespace OAuthProvider.Tests;

/// <summary>
/// Multi-tenant guarantees of the broker: every organization has its own credentials, providers and return
/// URLs, and none of it is reachable from another organization, from the platform, or without the
/// super admin's entitlement.
/// </summary>
[Collection("app")]
public class OrgScopedBrokerTests : IAsyncLifetime
{
    private const string AppReturn = "https://maya.example.com/auth/callback";
    private const string Verifier = "verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    private readonly BrokerFactory _f;
    private readonly HttpClient _c;

    public OrgScopedBrokerTests(BrokerFactory f)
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
    private sealed record Org(int Id, string Slug);

    private async Task<Org> SeedOrg(bool broker = true, bool custom = false, string? redirect = AppReturn, bool blocked = false)
    {
        var n = Guid.NewGuid().ToString("N")[..10];
        return await _f.WithDb(async (db, _) =>
        {
            var org = new Organization
            {
                Name = "o" + n, Slug = "org-" + n, AdminEmail = $"a{n}@x.test",
                BrokerEnabled = broker, CustomProvidersEnabled = custom, IsBlocked = blocked,
            };
            db.Organizations.Add(org);
            await db.SaveChangesAsync();
            if (redirect != null)
            {
                var project = new Project { OrganizationId = org.Id, Name = "p" };
                db.Projects.Add(project);
                await db.SaveChangesAsync();
                var client = new OAuthClient { ProjectId = project.Id, OrganizationId = org.Id, ClientId = "cl_" + n, Name = "c", ClientSecretHash = "x" };
                db.OAuthClients.Add(client);
                await db.SaveChangesAsync();
                db.OAuthClientRedirectUris.Add(new OAuthClientRedirectUri { OAuthClientId = client.Id, Uri = redirect });
                await db.SaveChangesAsync();
            }
            return new Org(org.Id, org.Slug);
        });
    }

    private Task SetOrg(int id, Action<Organization> change) => _f.WithDb(async (db, _) =>
    {
        var o = await db.Organizations.FirstAsync(x => x.Id == id);
        change(o);
        await db.SaveChangesAsync();
        return 0;
    });

    private static string Chal(string v) => ConnectService.ChallengeOf(v);

    private Task<HttpResponseMessage> Start(string? slug, string provider = "google", string ret = AppReturn) =>
        _c.GetAsync($"/connect/v1/start/{provider}?{(slug == null ? "" : $"org={slug}&")}challenge={Chal(Verifier)}&return={Uri.EscapeDataString(ret)}&state=s1");

    private async Task<List<string>> ProviderIds(string? slug)
    {
        var res = await _c.GetAsync("/connect/v1/providers" + (slug == null ? "" : $"?org={slug}"));
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        return JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.EnumerateArray()
            .Select(e => e.GetProperty("id").GetString()!).ToList();
    }

    private void GoogleUpstreamOk() => _f.Upstream.Respond = (_, _) =>
        FakeUpstream.Json(HttpStatusCode.OK, new { access_token = "ya29.ORG", refresh_token = "1//ORG", expires_in = 3599, scope = "openid email" });

    private static ConnectCustomProvider Custom(string id = "acme-idp") => new()
    {
        Id = id, Name = "Acme IdP", Group = id, AuthorizeUrl = "https://idp.acme-test.com/authorize",
        TokenUrl = "https://idp.acme-test.com/token", Scopes = "read", ScopeParam = "scope", ScopeSeparator = " ",
    };

    // 1 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task An_org_without_the_entitlement_is_shut_off_even_with_credentials_saved()
    {
        var org = await SeedOrg(broker: false);
        await _f.SeedGroup("google", "org-client-id", "org-secret-ABC", orgId: org.Id);

        Assert.Empty(await ProviderIds(org.Slug));
        Assert.Equal(HttpStatusCode.BadRequest, (await Start(org.Slug)).StatusCode);
    }

    // 2 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Unknown_blocked_and_unentitled_orgs_are_indistinguishable()
    {
        var blocked = await SeedOrg(blocked: true);
        var off = await SeedOrg(broker: false);
        await _f.SeedGroup("google", "cid", "sec", orgId: blocked.Id);

        var bodies = new List<string>();
        foreach (var slug in new[] { "no-such-org", blocked.Slug, off.Slug })
        {
            var p = await _c.GetAsync($"/connect/v1/providers?org={slug}");
            var s = await Start(slug);
            Assert.Equal(HttpStatusCode.OK, p.StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, s.StatusCode);
            bodies.Add(await p.Content.ReadAsStringAsync() + await s.Content.ReadAsStringAsync());
        }
        Assert.Single(bodies.Distinct());      // same answer, so slugs cannot be probed
    }

    // 3 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Org_credentials_and_platform_credentials_never_cross()
    {
        var org = await SeedOrg();
        var other = await SeedOrg();
        await _f.SeedGroup("google", "platform-id", "platform-secret");                  // platform
        await _f.SeedGroup("slack", "org-slack-id", "org-slack-secret", orgId: org.Id);  // org only

        var orgIds = await ProviderIds(org.Slug);
        Assert.Contains("slack", orgIds);
        Assert.DoesNotContain("google", orgIds);                      // platform's Google is not the org's
        Assert.DoesNotContain("slack", await ProviderIds(other.Slug));// another org does not see it
        Assert.DoesNotContain("slack", await ProviderIds(null));      // nor does the platform
        Assert.Contains("google", await ProviderIds(null));

        Assert.Equal(HttpStatusCode.BadRequest, (await Start(org.Slug, "google")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Start(other.Slug, "slack")).StatusCode);
    }

    // 4 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Full_flow_uses_the_orgs_own_client_and_returns_to_its_own_app()
    {
        var org = await SeedOrg();
        await _f.SeedGroup("google", "platform-id", "platform-secret");
        await _f.SeedGroup("google", "org-client-id", "org-secret-ABC", orgId: org.Id);
        GoogleUpstreamOk();

        var start = await Start(org.Slug);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var q = System.Web.HttpUtility.ParseQueryString(start.Headers.Location!.Query);
        Assert.Equal("org-client-id", q["client_id"]);               // authorize step uses the org's id

        var cb = await _c.GetAsync($"/connect/callback/google?code=4%2FCODE&state={Uri.EscapeDataString(q["state"]!)}");
        Assert.Equal(HttpStatusCode.Redirect, cb.StatusCode);
        Assert.StartsWith(AppReturn + "?handoff=", cb.Headers.Location!.ToString());

        var exchange = Assert.Single(_f.Upstream.Calls);             // token exchange used the org's secret, not the platform's
        Assert.Contains("client_id=org-client-id", exchange.Body);
        Assert.Contains("client_secret=org-secret-ABC", exchange.Body);
        Assert.DoesNotContain("platform", exchange.Body);

        var handoff = System.Web.HttpUtility.ParseQueryString(cb.Headers.Location!.Query)["handoff"]!;
        var claim = await _c.PostAsJsonAsync("/connect/v1/claim", new { handoff, verifier = Verifier });
        Assert.Equal(HttpStatusCode.OK, claim.StatusCode);

        // the audit trail is attributed to the org
        var events = await _f.WithDb((db, _) => db.ConnectEvents.AsNoTracking().Where(e => e.OrganizationId == org.Id).Select(e => e.Outcome).ToListAsync());
        Assert.Contains("started", events); Assert.Contains("connected", events);
    }

    // 5 ───────────────────────────────────────────────────────────────────────
    [Theory]
    [InlineData("http://127.0.0.1:5173/api/oauth/broker/return")]   // the Friend-only form is not an org app
    [InlineData("https://evil.example/auth/callback")]              // not registered
    [InlineData("https://maya.example.com/auth/callback?x=1")]      // registered URI + query
    [InlineData("https://maya.example.com/auth/other")]
    public async Task Org_return_must_be_exactly_a_registered_redirect_uri(string ret)
    {
        var org = await SeedOrg();
        await _f.SeedGroup("google", "cid", "sec", orgId: org.Id);
        Assert.Equal(HttpStatusCode.BadRequest, (await Start(org.Slug, ret: ret)).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await Start(org.Slug)).StatusCode);   // control: the registered one works
    }

    // 6 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task One_orgs_registered_redirect_cannot_be_used_by_another_org()
    {
        var a = await SeedOrg(redirect: "https://a.example.com/cb");
        var b = await SeedOrg(redirect: "https://b.example.com/cb");
        await _f.SeedGroup("google", "cid", "sec", orgId: a.Id);
        await _f.SeedGroup("google", "cid", "sec", orgId: b.Id);

        Assert.Equal(HttpStatusCode.Redirect, (await Start(a.Slug, ret: "https://a.example.com/cb")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Start(a.Slug, ret: "https://b.example.com/cb")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Start(b.Slug, ret: "https://a.example.com/cb")).StatusCode);
    }

    // 7 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task A_secret_copied_into_another_orgs_row_does_not_decrypt()
    {
        var a = await SeedOrg();
        var b = await SeedOrg();
        await _f.SeedGroup("google", "a-id", "a-secret", orgId: a.Id);
        await _f.SeedGroup("google", "b-id", "b-secret", orgId: b.Id);
        await _f.WithDb(async (db, _) =>
        {
            var from = await db.ConnectGroupSettings.FindAsync(a.Id, "google");
            var to = await db.ConnectGroupSettings.FindAsync(b.Id, "google");
            to!.EncryptedSecret = from!.EncryptedSecret;             // e.g. a bad DB edit or a bug
            await db.SaveChangesAsync();
            return 0;
        });

        Assert.Equal(HttpStatusCode.Redirect, (await Start(a.Slug)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Start(b.Slug)).StatusCode);   // bound to org A: authentication fails
    }

    // 8 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Revoking_the_entitlement_or_blocking_the_org_takes_effect_immediately_even_mid_flow()
    {
        var org = await SeedOrg();
        await _f.SeedGroup("google", "cid", "sec", orgId: org.Id);
        GoogleUpstreamOk();

        var start = await Start(org.Slug);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var state = System.Web.HttpUtility.ParseQueryString(start.Headers.Location!.Query)["state"]!;

        await SetOrg(org.Id, o => o.IsBlocked = true);               // blocked after the user left for Google
        var cb = await _c.GetAsync($"/connect/callback/google?code=c&state={Uri.EscapeDataString(state)}");
        Assert.DoesNotContain("handoff=", cb.Headers.Location?.ToString() ?? "");
        Assert.Empty(_f.Upstream.Calls);                             // no token exchange with the org's secret happened

        await SetOrg(org.Id, o => { o.IsBlocked = false; o.BrokerEnabled = false; });
        Assert.Equal(HttpStatusCode.BadRequest, (await Start(org.Slug)).StatusCode);
    }

    // 9 ───────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Refresh_is_org_scoped_and_never_falls_back_to_another_orgs_or_the_platforms_credentials()
    {
        var a = await SeedOrg();
        var b = await SeedOrg();
        await _f.SeedGroup("google", "a-id", "a-secret", orgId: a.Id);
        await _f.SeedGroup("google", "platform-id", "platform-secret");
        GoogleUpstreamOk();

        var ok = await _c.PostAsJsonAsync("/connect/v1/refresh", new { provider = "google", refreshToken = "1//R", org = a.Slug });
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Contains("client_id=a-id", Assert.Single(_f.Upstream.Calls).Body);

        _f.Upstream.Calls.Clear();
        var other = await _c.PostAsJsonAsync("/connect/v1/refresh", new { provider = "google", refreshToken = "1//R", org = b.Slug });
        Assert.Equal(HttpStatusCode.BadGateway, other.StatusCode);   // b has nothing configured
        Assert.Empty(_f.Upstream.Calls);
    }

    // 10 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Custom_providers_are_private_to_their_org_and_need_the_entitlement()
    {
        var a = await SeedOrg(custom: true);
        var b = await SeedOrg(custom: true);
        var noCustom = await SeedOrg(custom: false);

        await _f.WithDb(async (db, _) =>
        {
            var svc = new ConnectCustomProviderService(db);
            Assert.Contains("not enabled", await svc.SaveAsync(Custom(), noCustom.Id));      // entitlement is required
            Assert.Null(await svc.SaveAsync(Custom(), a.Id));
            Assert.Contains("built-in", await svc.SaveAsync(Custom("google"), a.Id));
            return 0;
        });

        Assert.NotNull(ConnectCatalog.Find("acme-idp", a.Id));
        Assert.Null(ConnectCatalog.Find("acme-idp", b.Id));                 // another org cannot see or use it
        Assert.Null(ConnectCatalog.Find("acme-idp"));                       // not on the platform either
        Assert.DoesNotContain(ConnectCatalog.All, p => p.Id == "acme-idp");

        // end to end: the org can start it, the other org cannot
        await _f.SeedGroup("acme-idp", "acme-id", "acme-secret", orgId: a.Id);
        var start = await Start(a.Slug, "acme-idp");
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        Assert.Equal("idp.acme-test.com", start.Headers.Location!.Host);
        await _f.SeedGroup("acme-idp", "acme-id", "acme-secret", orgId: b.Id);
        Assert.Equal(HttpStatusCode.BadRequest, (await Start(b.Slug, "acme-idp")).StatusCode);
    }

    // 11 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task An_org_cannot_shadow_a_platform_provider_and_loses_providers_when_the_entitlement_is_revoked()
    {
        var a = await SeedOrg(custom: true);
        await _f.WithDb(async (db, _) =>
        {
            var svc = new ConnectCustomProviderService(db);
            Assert.Null(await svc.SaveAsync(Custom("platform-only")));                           // super admin's (org 0)
            Assert.Contains("platform provider", await svc.SaveAsync(Custom("platform-only"), a.Id));
            Assert.Null(await svc.SaveAsync(Custom("mine"), a.Id));
            return 0;
        });
        Assert.NotNull(ConnectCatalog.Find("mine", a.Id));
        Assert.NotNull(ConnectCatalog.Find("platform-only", a.Id));          // platform providers are visible to every org

        await SetOrg(a.Id, o => o.CustomProvidersEnabled = false);
        await _f.WithDb(async (db, _) => { await ConnectCustomProviderService.ReloadAsync(db); return 0; });
        Assert.Null(ConnectCatalog.Find("mine", a.Id));                      // gone at once; the row is kept for when it is re-enabled
    }

    // 12 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Per_org_cap_on_custom_providers()
    {
        var a = await SeedOrg(custom: true);
        await _f.WithDb(async (db, _) =>
        {
            var svc = new ConnectCustomProviderService(db);
            for (var i = 0; i < ConnectCustomProviderService.MaxPerOrg; i++) Assert.Null(await svc.SaveAsync(Custom($"p-{i:00}"), a.Id));
            Assert.Contains("At most", await svc.SaveAsync(Custom("one-too-many"), a.Id));
            Assert.Null(await svc.SaveAsync(Custom("p-00"), a.Id));          // editing an existing one is still fine
            return 0;
        });
    }

    // 13 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Purge_removes_what_a_deleted_org_left_behind_and_keeps_the_rest()
    {
        var gone = await SeedOrg(redirect: null);
        var kept = await SeedOrg(redirect: null);
        await _f.SeedGroup("google", "g", "s", orgId: gone.Id);
        await _f.SeedGroup("google", "g", "s", orgId: kept.Id);
        await _f.SeedGroup("google", "g", "s");                              // platform
        await _f.WithDb(async (db, _) =>
        {
            db.ConnectCustomProviders.Add(new ConnectCustomProvider { OrganizationId = gone.Id, Id = "x1", Name = "x", Group = "x1", AuthorizeUrl = "https://i.example.com/a", TokenUrl = "https://i.example.com/t" });
            await db.SaveChangesAsync();
            await db.Organizations.Where(o => o.Id == gone.Id).ExecuteDeleteAsync();
            return 0;
        });

        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<ConnectService>().PurgeAsync();

        var left = await _f.WithDb((db, _) => db.ConnectGroupSettings.AsNoTracking().Select(s => s.OrganizationId).ToListAsync());
        Assert.DoesNotContain(gone.Id, left);
        Assert.Contains(kept.Id, left); Assert.Contains(0, left);
        Assert.Empty(await _f.WithDb((db, _) => db.ConnectCustomProviders.AsNoTracking().Where(p => p.OrganizationId == gone.Id).ToListAsync()));
    }

    // 14 ──────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task Platform_behaviour_is_unchanged_when_no_org_is_given()
    {
        await _f.SeedGroup("google", "platform-id", "platform-secret");
        var start = await Start(null, ret: "http://127.0.0.1:5173/api/oauth/broker/return");
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        Assert.Equal("platform-id", System.Web.HttpUtility.ParseQueryString(start.Headers.Location!.Query)["client_id"]);
        // and an org app's URL is not valid for the platform broker
        Assert.Equal(HttpStatusCode.BadRequest, (await Start(null, ret: AppReturn)).StatusCode);
    }
}
