using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Xunit;

namespace OAuthProvider.Tests;

/// <summary>The public home, privacy and terms pages need no login, say what the service really does, and leave /connect and /super alone.</summary>
[Collection("app")]
public class LegalPagesTests
{
    private readonly HttpClient _c;

    public LegalPagesTests(BrokerFactory f)
        => _c = f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private async Task<string> Html(string path)
    {
        var r = await _c.GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.StartsWith("text/html", r.Content.Headers.ContentType!.ToString());
        return await r.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task Home_is_public_and_links_to_the_policies()
    {
        var h = await Html("/");
        Assert.Contains("href=\"/privacy\"", h);
        Assert.Contains("href=\"/terms\"", h);
        Assert.Contains("OAuth", h);
    }

    [Fact]
    public async Task Privacy_states_the_google_limited_use_commitment_and_the_real_retention()
    {
        var p = await Html("/privacy");
        Assert.Contains("Google API Services User Data Policy", p);
        Assert.Contains("Limited Use", p);
        Assert.Contains("120 seconds", p);     // ConnectHandoff lifetime
        Assert.Contains("90 days", p);         // ConnectPurge of ConnectEvents
        Assert.Contains("no automatic deletion", p); // audit/WAF logs are not purged by the code
        Assert.Contains("[OWNER TO CONFIRM", p);
    }

    [Fact]
    public async Task Terms_are_public_and_flag_the_choices_only_the_owner_can_make()
    {
        var t = await Html("/terms");
        Assert.Contains("Acceptable use", t);
        Assert.Contains("[OWNER TO CONFIRM", t);
    }

    [Fact]
    public async Task Existing_routes_are_unchanged()
    {
        // /connect still answers JSON, and the admin area still demands a sign-in instead of showing a public page.
        var providers = await _c.GetAsync("/connect/v1/providers");
        Assert.Equal(HttpStatusCode.OK, providers.StatusCode);
        Assert.StartsWith("application/json", providers.Content.Headers.ContentType!.ToString());

        var super = await _c.GetAsync("/super/connections");
        Assert.NotEqual(HttpStatusCode.OK, super.StatusCode);
    }
}
