using System.Net;
using System.Text;

namespace OAuthProviderV2.Endpoints;

/// <summary>
/// Public, login-free pages: home (/ for signed-out visitors), /privacy and /terms.
/// Every statement here must stay true of the code (see LegalPagesTests). Facts that depend on how the
/// operator runs the service are read from configuration (Legal:*) or marked [OWNER TO CONFIRM].
/// </summary>
public static class LegalEndpoints
{
    public const string Effective = "6 December 2026";

    public static void MapLegal(this WebApplication app)
    {
        app.MapGet("/privacy", (IConfiguration c) => Page("Privacy policy", PrivacyBody(c)))
            .AllowAnonymous().DisableAntiforgery();
        app.MapGet("/terms", (IConfiguration c) => Page("Terms of service", TermsBody(c)))
            .AllowAnonymous().DisableAntiforgery();
    }

    /// <summary>
    /// Signed-out visitors to "/" get the public home page; signed-in users fall through to the dashboard
    /// exactly as before. Must run after UseAuthentication.
    /// </summary>
    public static void UsePublicHome(this WebApplication app)
    {
        app.Use(async (ctx, next) =>
        {
            if (HttpMethods.IsGet(ctx.Request.Method) && ctx.Request.Path == "/" && ctx.User.Identity?.IsAuthenticated != true)
            {
                var r = Page("Chougale connect and identity server", HomeBody(ctx.RequestServices.GetRequiredService<IConfiguration>()));
                await r.ExecuteAsync(ctx);
                return;
            }
            await next();
        });
    }

    // ── shared bits ──────────────────────────────────────────────────────────

    private static string H(string s) => WebUtility.HtmlEncode(s);

    private static string Operator(IConfiguration c) =>
        string.IsNullOrWhiteSpace(c["Legal:OperatorName"])
            ? "the operator of console.chougale.com (&ldquo;we&rdquo;, &ldquo;us&rdquo;)"
            : $"{H(c["Legal:OperatorName"]!)} (&ldquo;we&rdquo;, &ldquo;us&rdquo;), the operator of console.chougale.com";

    private static string Contact(IConfiguration c) =>
        string.IsNullOrWhiteSpace(c["Legal:ContactEmail"])
            ? "<strong>[OWNER TO CONFIRM: contact email]</strong>"
            : $"<a href=\"mailto:{H(c["Legal:ContactEmail"]!)}\">{H(c["Legal:ContactEmail"]!)}</a>";

    private static IResult Page(string title, string body)
    {
        var html = new StringBuilder();
        html.Append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
            .Append("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
            .Append("<title>").Append(H(title)).Append(" - console.chougale.com</title>")
            .Append("<style>body{font:16px/1.6 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1f2430;margin:0;background:#f6f7fb}")
            .Append("main{max-width:46rem;margin:0 auto;padding:2rem 1.25rem 4rem;background:#fff;min-height:100vh}")
            .Append("h1{font-size:1.8rem;margin:.2rem 0 1rem}h2{font-size:1.2rem;margin:2rem 0 .4rem}")
            .Append("nav a{margin-right:1rem}a{color:#3b4cca}footer{margin-top:3rem;font-size:.9rem;color:#5b6272}")
            .Append("ul{padding-left:1.3rem}li{margin:.25rem 0}</style></head><body><main>")
            .Append("<nav><a href=\"/\">Home</a><a href=\"/privacy\">Privacy policy</a><a href=\"/terms\">Terms of service</a>")
            .Append("<a href=\"/Account/Login\">Sign in</a></nav>")
            .Append(body)
            .Append("<footer>&copy; console.chougale.com &middot; <a href=\"/privacy\">Privacy</a> &middot; <a href=\"/terms\">Terms</a></footer>")
            .Append("</main></body></html>");
        return Results.Content(html.ToString(), "text/html; charset=utf-8");
    }

    // ── home ────────────────────────────────────────────────────────────────

    private static string HomeBody(IConfiguration c) => $$"""
<h1>Chougale connect and identity server</h1>
<p>This is a multi-tenant sign-in and OAuth service. Organizations (tenants) register here, create projects and
applications, and use the server to sign their own users in. It provides:</p>
<ul>
<li><strong>Sign-up and sign-in</strong> for organizations and their users, including optional &ldquo;Continue with Google&rdquo; for organization apps.</li>
<li><strong>An OAuth 2.0 / OpenID Connect-style provider</strong> (authorization code with PKCE, refresh tokens, optional DPoP) that applications use to sign users in.</li>
<li><strong>Tenant and user management</strong>: each organization&rsquo;s administrators manage their own users, projects, applications, sign-up rules and audit log.</li>
<li><strong>An optional connect relay</strong>: with your permission, applications can obtain access to your Google, Microsoft, Slack, GitHub, Spotify or Zoom account through this server, without every app needing its own developer registration. The Friend / Maya assistant is one example of an app that uses it. It is not the only one.</li>
</ul>
<p>Read how we handle data in the <a href="/privacy">privacy policy</a> and the rules for using the service in the <a href="/terms">terms of service</a>.</p>
<p>Questions or requests about your data: {{Contact(c)}}.</p>
""";

    // ── privacy ─────────────────────────────────────────────────────────────

    private static string PrivacyBody(IConfiguration c) => $$"""
<h1>Privacy policy</h1>
<p>Effective {{Effective}}. This policy covers console.chougale.com, run by {{Operator(c)}}. It describes what the service
actually stores and does. Items marked <strong>[OWNER TO CONFIRM]</strong> are operating details the operator must confirm.</p>

<h2>1. Who is responsible for what</h2>
<ul>
<li><strong>Organization (tenant) data.</strong> An organization&rsquo;s administrators decide who has an account, how people may sign up, and which applications use the service. For the accounts and activity of an organization&rsquo;s users we act as a processor (service provider) on the organization&rsquo;s behalf, and the organization is responsible for having a lawful basis and for informing its users.</li>
<li><strong>Our own data.</strong> For accounts that sign up with us directly (for example an organization administrator), our security and audit records, and anything described under &ldquo;Connect relay&rdquo; below, we decide how the data is used and are the controller. We do not take payments and hold no billing data. <strong>[OWNER TO CONFIRM: if billing is added, update this.]</strong></li>
</ul>

<h2>2. What we collect</h2>
<p><strong>Account data</strong> (stored in the service&rsquo;s database): email address and user name; first and last name where provided; a salted password hash (never the password itself) for accounts that use a password; whether the account is active and the email verified; the organization and roles the account belongs to; project membership; the time the account was created and last signed in; failed-sign-in counters and lock-out state; an invitation or email-verification token while one is pending.</p>
<p><strong>Sign-in with Google.</strong> Where an organization enables &ldquo;Continue with Google&rdquo;, we ask Google only for your basic profile: openid, email and profile. We use your verified Google email address and Google account identifier to find or create your account. We do not keep any Google access token from this sign-in.</p>
<p><strong>OAuth records.</strong> To operate the OAuth provider we store authorization codes (short-lived), the refresh tokens issued to applications (until they expire, the lifetime being set per application, default 30 days, or until revoked), and the scopes granted.</p>
<p><strong>Audit log.</strong> Sign-in, sign-out, account and administration events are logged with: event type, success or failure, the account email and id, the affected resource, the IP address, the browser user-agent and the browser, operating system and device type derived from it, and the time. The log has fields for country and city, but we do not look up or fill in location.</p>
<p><strong>Security (firewall) log.</strong> Requests that the firewall blocks are logged with IP address, path, method, query string, user-agent, the rule that matched and the time. Requests are also counted per IP address to apply rate limits.</p>
<p><strong>Cookies.</strong> We use only essential cookies: a sign-in cookie (.OAuthProvider.Auth, HTTP-only and secure, up to 7 days with sliding renewal), anti-forgery cookies that protect forms, and a &ldquo;saved accounts&rdquo; cookie (up to 30 days) that remembers the accounts you have signed in with on this browser so you can switch between them. No advertising or analytics cookies are used.</p>
<p><strong>Email.</strong> We send one-time codes, invitations and verification emails through the SMTP server configured for the service or for your organization. Those messages pass through that mail provider. <strong>[OWNER TO CONFIRM: name the SMTP provider.]</strong></p>

<h2>3. Connect relay (Google, Microsoft, Slack, GitHub, Spotify, Zoom)</h2>
<p>When an application asks to connect one of your accounts, you sign in and approve access at that provider. The provider returns a one-time code to this server, which exchanges it for tokens and keeps them, encrypted, for at most 120 seconds so the application that started the request can collect them once. Expired entries are deleted automatically (the clean-up runs every minute). Refresh and revoke requests are passed to the provider and the result is returned to the application; we do not store the refreshed tokens.</p>
<p>We keep a minimal log of each connection attempt: time, provider and outcome (started, connected, refused, failed, refreshed or revoked), together with the organization it belongs to. It holds no account name, email address, IP address or token. These entries are deleted after 90 days. Each organization&rsquo;s own provider credentials, if it adds them, are stored encrypted.</p>
<p>We do not read, copy or store the content of your mail, calendar, files, messages, playlists or contacts. The application you connected does that, under its own privacy policy.</p>
<p><strong>Google API Services User Data Policy.</strong> This service&rsquo;s use and transfer of information received from Google APIs adheres to the <a href="https://developers.google.com/terms/api-services-user-data-policy">Google API Services User Data Policy</a>, including the Limited Use requirements. Data from Google APIs is used only to provide the connection you asked for, is not sold, is not used for advertising, is not transferred to anyone other than the application you authorized (or as required by law), is not read by people except with your consent, for security or to comply with law, and is not used to develop or train AI models.</p>

<h2>4. How long we keep it</h2>
<ul>
<li>Connect hand-off tokens: at most 120 seconds. Connection log: 90 days.</li>
<li>Authorization codes and refresh tokens: until they expire or are revoked.</li>
<li>Account data: for as long as the account exists. Removing a user from an organization ends their membership; the account record itself stays until it is deleted on request (see section 7).</li>
<li>Audit log and firewall log: <strong>no automatic deletion is built in at the moment</strong>; they are kept until the operator removes them. <strong>[OWNER TO CONFIRM: the retention period you will apply, for example 12 months.]</strong></li>
<li>Backups of the database are kept by the operator for disaster recovery. <strong>[OWNER TO CONFIRM: how long backups are kept.]</strong></li>
</ul>

<h2>5. Sharing and sub-processors</h2>
<p>We do not sell personal data and do not use it for advertising. Data goes only to: (a) the identity or API provider you chose, when you connect or sign in with it; (b) the application you authorized, which receives the tokens or profile you approved; (c) the organization that owns your account, whose administrators can see your account details and audit entries for that organization; (d) the infrastructure we run on: the server host, and Cloudflare, which carries traffic to the service and so sees requests in transit, and the SMTP provider above. <strong>[OWNER TO CONFIRM: hosting location and company.]</strong> We may disclose data when the law requires it.</p>

<h2>6. Security</h2>
<p>Traffic is encrypted with HTTPS. Passwords are stored only as salted hashes. Provider client secrets and relay tokens are encrypted at rest. Sign-in is rate-limited and accounts lock after repeated failures. The OAuth provider requires PKCE. No system is perfectly secure; if we learn of a breach affecting you we will tell the affected organizations and users as the law requires.</p>

<h2>7. Your rights and choices</h2>
<p>You may ask us or your organization&rsquo;s administrator to access, correct, export or delete your data, and to stop processing it. For an account that belongs to an organization, contact that organization first; it controls the account. We act on its instructions and can help directly: {{Contact(c)}}. There is no self-service export or account deletion yet; requests are handled by hand. <strong>[OWNER TO CONFIRM: your response time, for example 30 days.]</strong></p>
<p>To stop a connection: use the Disconnect option in the application, and remove access on the provider&rsquo;s page (for Google: <a href="https://myaccount.google.com/permissions">myaccount.google.com/permissions</a>).</p>

<h2>8. Children and international use</h2>
<p>The service is not directed at children under 16 and we do not knowingly create accounts for them. Data is processed where the server runs, which may be outside your country. <strong>[OWNER TO CONFIRM: server location and any transfer terms.]</strong></p>

<h2>9. Changes and contact</h2>
<p>We will post changes on this page with a new effective date. Contact: {{Contact(c)}}.</p>
""";

    // ── terms ───────────────────────────────────────────────────────────────

    private static string TermsBody(IConfiguration c) => $$"""
<h1>Terms of service</h1>
<p>Effective {{Effective}}. These terms govern your use of console.chougale.com, run by {{Operator(c)}}. By creating an account or using the service you agree to them. If you use the service for an organization, you confirm you may bind it.</p>

<h2>1. The service</h2>
<p>The service provides sign-up and sign-in, an OAuth provider, tenant and user management, and an optional connect relay to third-party accounts. It is provided free of charge, &ldquo;as is&rdquo; and &ldquo;as available&rdquo;. We may change, pause or stop any part of it.</p>

<h2>2. Accounts</h2>
<ul>
<li>Give accurate information, keep your credentials secret, and tell us promptly if you think an account was compromised. You are responsible for activity under your account.</li>
<li>You may use only accounts you own or are authorized to use.</li>
<li>Your organization&rsquo;s administrators control the accounts in their organization, including adding, disabling and removing users, and can see account details and audit entries for it.</li>
</ul>

<h2>3. Organization administrators</h2>
<p>If you administer an organization you are responsible for its users and applications: you must have a lawful basis for the data you put in, give your users any required notices, handle their requests, set sign-up rules appropriately, keep your client secrets and provider credentials safe, and make sure your applications comply with the law and the terms of every provider you connect. We act for you as a processor for your users&rsquo; data, as described in the <a href="/privacy">privacy policy</a>.</p>

<h2>4. Acceptable use</h2>
<p>Do not: break the law or others&rsquo; rights; attack, probe, scan or overload the service or other users; try to bypass rate limits, the firewall or security controls; access data that is not yours; send spam or phishing; or use the connect relay to obtain access you are not entitled to. We may rate-limit, block, suspend or remove any account, organization or application that does, with or without notice where needed to protect the service.</p>

<h2>5. Connect relay and third-party providers</h2>
<p>Connections to Google, Microsoft, Slack, GitHub, Spotify, Zoom and other providers are subject to those providers&rsquo; own terms and policies, which you must follow. Providers may change their rules, limits or availability, and may expire or revoke tokens (for example Google tokens for apps in testing mode expire after 7 days). We are not responsible for a provider&rsquo;s outage, decisions or changes. You can disconnect at any time as described in the privacy policy.</p>

<h2>6. Your content and our rights</h2>
<p>You keep ownership of your data. You give us permission to process it only to run the service as described in the privacy policy. The service&rsquo;s software and branding remain ours or our licensors&rsquo;. Anything the operator publishes as open source is governed by its own license.</p>

<h2>7. Availability and no warranty</h2>
<p>We do not promise the service will be uninterrupted, error-free or secure, and we give no warranty of any kind, to the extent the law allows. Keep your own backups of anything important.</p>

<h2>8. Liability</h2>
<p>To the extent the law allows, we are not liable for indirect, incidental or consequential loss, or for loss of data, profit or business, and our total liability for any claim relating to the service is limited to the amount you paid us in the 12 months before the claim (which for a free service is zero). Nothing here limits liability that cannot be limited by law. <strong>[OWNER TO CONFIRM: liability cap and wording, ideally after legal advice for your country.]</strong></p>

<h2>9. Termination</h2>
<p>You may stop using the service and ask us to delete your account at any time. We may suspend or end your access if you break these terms or the law, or if we stop the service. Sections that by nature should survive (liability, acceptable-use consequences, governing law) survive termination.</p>

<h2>10. Governing law and disputes</h2>
<p>These terms are governed by the laws of <strong>[OWNER TO CONFIRM: country/state]</strong>, and the courts of <strong>[OWNER TO CONFIRM: city/jurisdiction]</strong> have jurisdiction, except where mandatory consumer law gives you other rights.</p>

<h2>11. Changes and contact</h2>
<p>We may update these terms; the new date will appear on this page and continued use means acceptance. Contact: {{Contact(c)}}. See also the <a href="/privacy">privacy policy</a>.</p>
""";
}
