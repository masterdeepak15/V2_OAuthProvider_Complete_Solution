using System.Text.Json;
using Microsoft.AspNetCore.Cors;
using OAuthProviderV2.Services.Connect;

namespace OAuthProviderV2.Endpoints;

/// <summary>Friend connect broker: /connect/** (see Docs/BROKER-SPEC.md). No cookies, no CORS.</summary>
public static class ConnectEndpoints
{
    private const int MaxBody = 4096;

    public static void MapConnect(this WebApplication app)
    {
        var g = app.MapGroup("/connect")
            .WithMetadata(new DisableCorsAttribute())
            .DisableAntiforgery()
            .AddEndpointFilter(async (ctx, next) =>
            {
                var http = ctx.HttpContext;
                var cfg = http.RequestServices.GetRequiredService<IConfiguration>();
                var env = http.RequestServices.GetRequiredService<IHostEnvironment>();
                var requireHttps = cfg.GetValue("Connect:RequireHttps", !env.IsDevelopment());
                if (requireHttps && !http.Request.IsHttps) return Results.Json(new { error = "https_required" }, statusCode: 400);
                http.Response.Headers.CacheControl = "no-store";
                http.Response.Headers.Pragma = "no-cache";
                return await next(ctx);
            });

        // Optional ?org=<slug> selects an organization's own broker (its credentials, providers and return URLs).
        // Without it the platform broker answers, exactly as before. An unknown / blocked / un-entitled org looks
        // the same as one with nothing configured, so slugs cannot be probed.
        g.MapGet("/v1/providers", async (string? org, ConnectService svc) =>
        {
            var orgId = await svc.ResolveOrgAsync(org);
            return Results.Json(orgId == null ? new List<ProviderInfo>() : await svc.ListProvidersAsync(orgId.Value), ConnectService.Json);
        });

        g.MapGet("/v1/start/{provider}", async (string provider, string? challenge, string? @return, string? state, string? org, ConnectService svc) =>
        {
            var orgId = await svc.ResolveOrgAsync(org);
            var url = orgId == null ? null : await svc.StartAsync(provider, challenge, @return, state, orgId.Value);
            // A person's browser opens this URL, so a bad request gets a readable page, not raw JSON.
            return url == null ? InvalidLinkPage() : Results.Redirect(url);
        });

        g.MapGet("/callback/{group}", async (string group, string? code, string? state, string? error, ConnectService svc) =>
        {
            var url = await svc.CallbackAsync(group, code, state, error);
            return url == null
                ? InvalidLinkPage()
                : Results.Redirect(url);
        });

        g.MapPost("/v1/claim", async (HttpContext http, ConnectService svc) =>
        {
            var body = await ReadJson(http);
            var tokens = body == null ? null : await svc.ClaimAsync(Prop(body.Value, "handoff"), Prop(body.Value, "verifier"));
            return tokens == null
                ? Results.Json(new { error = "invalid_handoff" }, statusCode: 400)
                : Results.Json(tokens, ConnectService.Json);
        });

        g.MapPost("/v1/refresh", async (HttpContext http, ConnectService svc) =>
        {
            var body = await ReadJson(http);
            if (body == null) return Results.Json(new { error = "invalid_request" }, statusCode: 400);
            var orgId = await svc.ResolveOrgAsync(Prop(body.Value, "org"));
            if (orgId == null) return Results.Json(new { error = "invalid_grant" }, statusCode: 400);
            var (outcome, result) = await svc.RefreshAsync(Prop(body.Value, "provider"), Prop(body.Value, "refreshToken"), orgId.Value);
            return outcome switch
            {
                RefreshOutcome.Ok => Results.Json(result, ConnectService.Json),
                RefreshOutcome.InvalidGrant => Results.Json(new { error = "invalid_grant" }, statusCode: 400),
                _ => Results.Json(new { error = "upstream" }, statusCode: 502),
            };
        });

        g.MapPost("/v1/revoke", async (HttpContext http, ConnectService svc) =>
        {
            var body = await ReadJson(http);
            if (body != null && await svc.ResolveOrgAsync(Prop(body.Value, "org")) is { } orgId)
                await svc.RevokeAsync(Prop(body.Value, "provider"), Prop(body.Value, "token"), orgId);
            return Results.NoContent();
        });
    }

    // Static page, nothing from the request is echoed into it.
    private const string InvalidLinkHtml =
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
        "<title>Link no longer valid</title><style>body{font-family:system-ui,sans-serif;background:#f5f6f8;color:#1f2430;display:flex;" +
        "min-height:100vh;margin:0;align-items:center;justify-content:center}main{background:#fff;max-width:26rem;margin:1rem;padding:2rem;" +
        "border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08)}h1{font-size:1.2rem;margin:0 0 .75rem}p{margin:0;line-height:1.5;color:#4a5160}</style>" +
        "</head><body><main><h1>This sign-in link is no longer valid</h1><p>It may have expired, been used already, or been cancelled. " +
        "Go back to the app you were using and press <b>Connect</b> again. You can close this tab.</p></main></body></html>";

    private static IResult InvalidLinkPage() => Results.Content(InvalidLinkHtml, "text/html; charset=utf-8", statusCode: 400);

    private static string? Prop(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;

    /// <summary>Reads a JSON object body of at most 4 KB; null when oversized or malformed.</summary>
    private static async Task<JsonElement?> ReadJson(HttpContext http)
    {
        if (http.Request.ContentLength > MaxBody) return null;
        using var ms = new MemoryStream();
        var buf = new byte[1024];
        int n;
        while ((n = await http.Request.Body.ReadAsync(buf)) > 0)
        {
            ms.Write(buf, 0, n);
            if (ms.Length > MaxBody) return null;
        }
        try { return JsonDocument.Parse(ms.ToArray()).RootElement.Clone(); }
        catch (JsonException) { return null; }
    }
}
