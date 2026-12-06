using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OAuthProviderV2.Components;
using OAuthProviderV2.Data;
using OAuthProviderV2.Endpoints;
using OAuthProviderV2.Services.Connect;
using OAuthProviderV2.Middleware;
using OAuthProviderV2.Models;
using OAuthProviderV2.Services;
using OAuthProviderV2.Services.Audit;
using OAuthProviderV2.Services.Email;
using OAuthProviderV2.Services.Otp;

var builder = WebApplication.CreateBuilder(args);

// ── Production safety: refuse to start with the sample signing key ───────────
if (!builder.Environment.IsDevelopment())
{
    var key = builder.Configuration["Jwt:SigningKey"];
    if (string.IsNullOrWhiteSpace(key) || key.Length < 32 || key.Contains("ChangeThisInProduction"))
        throw new InvalidOperationException(
            "Jwt:SigningKey must be set (env Jwt__SigningKey) to a random value of at least 32 characters.");
}

// ── Database ──────────────────────────────────────────────────────────────────
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(
        builder.Configuration.GetConnectionString("DefaultConnection"),
        b => b.MigrationsAssembly(typeof(ApplicationDbContext).Assembly.FullName)
    )
);

// ── Identity ──────────────────────────────────────────────────────────────────
builder.Services.AddIdentity<ApplicationUser, IdentityRole>(options =>
{
    options.Password.RequireDigit           = true;
    options.Password.RequireLowercase       = true;
    options.Password.RequireUppercase       = true;
    options.Password.RequireNonAlphanumeric = true;
    options.Password.RequiredLength         = 8;
    options.Lockout.DefaultLockoutTimeSpan  = TimeSpan.FromMinutes(15);
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.SignIn.RequireConfirmedAccount  = false;
})
.AddEntityFrameworkStores<ApplicationDbContext>()
.AddDefaultTokenProviders();

// ── "Continue with Google" for organization apps ──────────────────────────────
// One shared platform Google app. Registered only when configured, so with no credentials nothing changes.
// Whether a given app shows the button is decided per organization (entitlement + org admin's choice).
var googleLoginId = builder.Configuration["GoogleLogin:ClientId"];
var googleLoginSecret = builder.Configuration["GoogleLogin:ClientSecret"];
if (!string.IsNullOrWhiteSpace(googleLoginId) && !string.IsNullOrWhiteSpace(googleLoginSecret))
{
    builder.Services.AddAuthentication().AddGoogle("Google", o =>
    {
        o.ClientId = googleLoginId;
        o.ClientSecret = googleLoginSecret;
        o.SignInScheme = IdentityConstants.ExternalScheme;
        o.CallbackPath = "/signin-google";                    // register https://<issuer>/signin-google at Google
        o.SaveTokens = false;                                 // identity only: we never keep Google tokens
        o.Scope.Clear();
        o.Scope.Add("openid"); o.Scope.Add("email"); o.Scope.Add("profile");
        o.ClaimActions.MapJsonKey("email_verified", "email_verified");
        // Cancelling at Google, an expired/replayed callback or a missing state must land on the login page
        // with a message, not on a 500 page. Only the app's own login callback is ever redirected to.
        o.Events.OnRemoteFailure = ctx =>
        {
            var target = ctx.Properties?.RedirectUri;
            ctx.Response.Redirect(!string.IsNullOrEmpty(target) && target.StartsWith("/Account/Login", StringComparison.Ordinal)
                ? target + "&remoteError=1"
                : "/Account/Login");
            ctx.HandleResponse();
            return Task.CompletedTask;
        };
    });
}

// ── Cookie auth (login/logout via static Razor Pages) ─────────────────────────
builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.HttpOnly     = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite     = SameSiteMode.Lax;
    options.Cookie.Name         = ".OAuthProvider.Auth";
    options.LoginPath           = "/Account/Login";
    options.LogoutPath          = "/Account/Logout";
    options.ExpireTimeSpan      = TimeSpan.FromDays(7);
    options.SlidingExpiration   = true;
});

// ── Authorization ─────────────────────────────────────────────────────────────
builder.Services.AddAuthorization();
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddScoped<AuthenticationStateProvider,
    IdentityRevalidatingAuthenticationStateProvider>();

// ── Data Protection ───────────────────────────────────────────────────────────
// Keys are persisted so auth cookies / antiforgery tokens survive container restarts.
var dpBuilder = builder.Services.AddDataProtection().SetApplicationName("OAuthProviderV2");
var dpPath = builder.Configuration["DataProtection:KeysPath"];
if (!string.IsNullOrWhiteSpace(dpPath))
    dpBuilder.PersistKeysToFileSystem(new DirectoryInfo(dpPath));

// ── Reverse proxy (TLS terminated upstream) ──────────────────────────────────
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
    // Only reachable from the private docker network, so trust the proxy there.
    o.KnownNetworks.Clear();
    o.KnownProxies.Clear();
});

// ── Application Services ──────────────────────────────────────────────────────
builder.Services.AddSingleton<IDpopService, DpopService>();
builder.Services.AddScoped<IJwtService, JwtService>();
builder.Services.AddScoped<IOAuthService, OAuthService>();
builder.Services.AddScoped<IOrganizationService, OrganizationService>();
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<IEmailService, EmailService>();
builder.Services.AddScoped<IOtpService, OtpService>();
builder.Services.AddScoped<IAccountSessionService, AccountSessionService>();

// ── Connect broker (BROKER-SPEC) ─────────────────────────────────────────────
builder.Services.AddSingleton(ConnectCrypto.FromConfig(builder.Configuration, builder.Environment.IsDevelopment()));
builder.Services.AddScoped<ConnectService>();
builder.Services.AddScoped<ConnectCustomProviderService>();
builder.Services.AddScoped<OAuthProviderV2.Services.OrgSignIn.FederatedLoginService>();
builder.Services.AddScoped<OAuthProviderV2.Services.OrgSignIn.OrgSignInService>();
builder.Services.AddHostedService<ConnectPurgeService>();
builder.Services.AddHttpClient(ConnectService.HttpClientName)
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        ConnectCallback = SsrfGuard.ConnectAsync,   // never reach private/loopback/metadata addresses
    })
    .ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(20));

// ── Memory cache (PKCE state, OTP temp storage) ───────────────────────────────
builder.Services.AddMemoryCache();

// ── HTTP Context ──────────────────────────────────────────────────────────────
builder.Services.AddHttpContextAccessor();

// ── CORS — per-client dynamic policy ─────────────────────────────────────────
// Individual client CORS is enforced in OAuthController using ValidateCorsOriginAsync
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
        policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod());
});

// ── Razor Pages (static SSR auth pages) ──────────────────────────────────────
builder.Services.AddRazorPages();

// ── Blazor Server (interactive admin dashboard) ───────────────────────────────
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

// ── MVC Controllers (OAuth 2.0 endpoints) ────────────────────────────────────
builder.Services.AddControllers();

// ── HTTPS / HSTS ──────────────────────────────────────────────────────────────
builder.Services.AddHsts(options =>
{
    options.Preload          = true;
    options.IncludeSubDomains = true;
    options.MaxAge           = TimeSpan.FromDays(365);
});

// ─────────────────────────────────────────────────────────────────────────────
var app = builder.Build();

app.UseForwardedHeaders();
// Behind a TLS-terminating tunnel (Cloudflare) the hop to us is plain HTTP; treat the request as HTTPS
// so secure cookies, the /connect HTTPS check and generated URLs are correct.
if (app.Configuration.GetValue<bool>("Connect:AssumeHttps"))
    app.Use((ctx, next) => { ctx.Request.Scheme = "https"; return next(); });
app.MapGet("/healthz", () => Results.Ok("ok")).AllowAnonymous();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

if (!app.Configuration.GetValue<bool>("DisableHttpsRedirection"))
    app.UseHttpsRedirection();
app.UseStaticFiles();

// ── WAF Middleware (must be early in the pipeline) ────────────────────────────
app.UseMiddleware<WafMiddleware>();

app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UsePublicHome();   // signed-out visitors to "/" see the public home page
app.UseAuthorization();
app.UseAntiforgery();
app.UseMiddleware<MustChangePasswordMiddleware>();

// Static SSR pages
app.MapRazorPages();

// OAuth REST endpoints
app.MapControllers();

// Friend connect broker
app.MapConnect();

// Public pages: /privacy and /terms (the home page is UsePublicHome)
app.MapLegal();

// Interactive Blazor
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

// ── Seed ──────────────────────────────────────────────────────────────────────
await DbSeeder.SeedAsync(app.Services);
using (var scope = app.Services.CreateScope())
    await ConnectCustomProviderService.ReloadAsync(scope.ServiceProvider.GetRequiredService<ApplicationDbContext>());

app.Run();

public partial class Program { }
