using Microsoft.AspNetCore.Identity;
using OAuthProviderV2.Models;

namespace OAuthProviderV2.Services;

/// <summary>Sends signed-in users flagged MustChangePassword to /Account/ChangePassword until they set a new one.</summary>
public sealed class MustChangePasswordMiddleware
{
    private static readonly string[] Skip =
    {
        "/account/changepassword", "/account/logout", "/connect", "/healthz", "/_framework", "/_blazor",
        "/.well-known", "/token", "/userinfo", "/revoke",
    };

    private readonly RequestDelegate _next;
    public MustChangePasswordMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext ctx, UserManager<ApplicationUser> users)
    {
        var path = ctx.Request.Path.Value?.ToLowerInvariant() ?? "/";
        if (ctx.User.Identity?.IsAuthenticated == true
            && !Path.HasExtension(path)
            && !Skip.Any(s => path == s || path.StartsWith(s + "/")))
        {
            var user = await users.GetUserAsync(ctx.User);
            if (user is { MustChangePassword: true })
            {
                ctx.Response.Redirect("/Account/ChangePassword");
                return;
            }
        }
        await _next(ctx);
    }
}
