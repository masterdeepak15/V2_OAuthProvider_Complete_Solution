using Xunit;
using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;

namespace OAuthProvider.Tests;

/// <summary>Browser-facing /connect pages are readable HTML, and per-IP limits cannot be dodged with a forged X-Forwarded-For.</summary>
[Collection("app")]
public class ConnectHardeningTests
{
    private readonly HttpClient _c;

    public ConnectHardeningTests(BrokerFactory f)
        => _c = f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    [Fact]
    public async Task A_bad_start_link_shows_a_readable_page_not_json()
    {
        var res = await _c.GetAsync("/connect/v1/start/google?challenge=short&return=https%3A%2F%2Fevil.example%2Fx&state=ZZMARKER");
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.StartsWith("text/html", res.Content.Headers.ContentType!.ToString());
        var body = await res.Content.ReadAsStringAsync();
        Assert.Contains("no longer valid", body);
        Assert.DoesNotContain("ZZMARKER", body);                 // nothing from the request is echoed
        Assert.DoesNotContain("evil.example", body);
        Assert.DoesNotContain("invalid_request", body);
    }

    [Fact]
    public async Task A_bad_callback_shows_the_same_page()
    {
        var res = await _c.GetAsync("/connect/callback/google?code=x&state=nope");
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.StartsWith("text/html", res.Content.Headers.ContentType!.ToString());
        Assert.Contains("no longer valid", await res.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Machine_endpoints_still_answer_with_json()
    {
        var claim = await _c.PostAsync("/connect/v1/claim", new StringContent("{\"handoff\":\"x\",\"verifier\":\"y\"}", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, claim.StatusCode);
        Assert.StartsWith("application/json", claim.Content.Headers.ContentType!.ToString());
        Assert.Contains("invalid_handoff", await claim.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_forged_forwarded_for_cannot_dodge_the_rate_limit()
    {
        // The proxy appends the real client as the LAST hop; the first hop is whatever the caller sent.
        // Rotating the forged first hop must not give a fresh allowance: all of this is one client.
        var real = $"198.51.100.{Random.Shared.Next(1, 250)}";
        var limited = 0;
        for (var i = 0; i < 80; i++)
        {
            var req = new HttpRequestMessage(HttpMethod.Get, "/connect/v1/providers");
            req.Headers.Add("X-Forwarded-For", $"203.0.113.{i + 1}, {real}");
            if ((await _c.SendAsync(req)).StatusCode == HttpStatusCode.TooManyRequests) limited++;
        }
        Assert.True(limited > 0, "the per-IP limit never triggered: a forged X-Forwarded-For hop is being trusted");
    }
}
