namespace OAuthProviderV2.Services.Connect;

public enum ProviderKind { Relay, Device }

public sealed record ConnectProvider(
    string Id, string Name, string Group, ProviderKind Kind,
    string? AuthorizeUrl, string? TokenUrl, string? RevokeUrl,
    string Scopes, string ScopeParam, string ScopeSeparator,
    (string Key, string Value)[] ExtraAuthorizeParams,
    bool TokenBasicAuth = false);

/// <summary>The fixed provider table (BROKER-SPEC section 3). Code, not admin-editable.</summary>
public static class ConnectCatalog
{
    private static readonly (string, string)[] GoogleExtra =
        { ("access_type", "offline"), ("prompt", "consent"), ("include_granted_scopes", "true") };
    private static readonly (string, string)[] MsExtra = { ("prompt", "select_account") };
    private static readonly (string, string)[] None = Array.Empty<(string, string)>();

    private const string GAuth = "https://accounts.google.com/o/oauth2/v2/auth";
    private const string GToken = "https://oauth2.googleapis.com/token";
    private const string GRevoke = "https://oauth2.googleapis.com/revoke";
    private const string MAuth = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
    private const string MToken = "https://login.microsoftonline.com/common/oauth2/v2.0/token";

    private static ConnectProvider G(string id, string name, string scopes) =>
        new(id, name, "google", ProviderKind.Relay, GAuth, GToken, GRevoke, scopes, "scope", " ", GoogleExtra);
    private static ConnectProvider M(string id, string name, string scopes) =>
        new(id, name, "microsoft", ProviderKind.Relay, MAuth, MToken, null, scopes, "scope", " ", MsExtra);

    public static readonly IReadOnlyList<ConnectProvider> BuiltIn = new[]
    {
        G("google", "Google (Gmail)", "openid email https://mail.google.com/"),
        G("google-calendar", "Google Calendar", "openid email https://www.googleapis.com/auth/calendar"),
        G("google-drive", "Google Drive", "openid email https://www.googleapis.com/auth/drive.readonly"),
        M("microsoft", "Microsoft (Outlook)", "openid email profile offline_access https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send"),
        M("microsoft-calendar", "Microsoft Calendar", "openid email profile offline_access https://graph.microsoft.com/Calendars.ReadWrite"),
        M("microsoft-onedrive", "Microsoft OneDrive", "openid email profile offline_access https://graph.microsoft.com/Files.Read"),
        // Teams meetings: same Microsoft app/credentials, but work or school accounts only (the "organizations" authority).
        new("microsoft-teams", "Microsoft Teams", "microsoft", ProviderKind.Relay,
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/token", null,
            "offline_access User.Read OnlineMeetings.ReadWrite", "scope", " ", MsExtra),
        new("slack", "Slack", "slack", ProviderKind.Relay,
            "https://slack.com/oauth/v2/authorize", "https://slack.com/api/oauth.v2.access", "https://slack.com/api/auth.revoke",
            "channels:read channels:history chat:write users:read search:read", "user_scope", ",", None),
        new("github", "GitHub", "github", ProviderKind.Device,
            null, "https://github.com/login/oauth/access_token", null, "read:user repo", "scope", " ", None),
        new("spotify", "Spotify", "spotify", ProviderKind.Relay,
            "https://accounts.spotify.com/authorize", "https://accounts.spotify.com/api/token", null,
            "user-read-private user-read-email streaming user-modify-playback-state user-read-playback-state playlist-read-private",
            "scope", " ", None),
        new("zoom", "Zoom", "zoom", ProviderKind.Relay,
            "https://zoom.us/oauth/authorize", "https://zoom.us/oauth/token", null,
            "", "scope", " ", None, TokenBasicAuth: true),
    };

    // Built-in table + providers added from the console. Swapped atomically. Custom providers are keyed by
    // owning organization (0 = platform, added by the super admin); an org only ever sees the built-ins,
    // the platform's own custom providers, and its own.
    private sealed record Snapshot(
        IReadOnlyList<ConnectProvider> Platform,
        IReadOnlyDictionary<int, IReadOnlyList<ConnectProvider>> PerOrg,
        HashSet<string> Hosts);
    private static volatile Snapshot _snap = Build(Array.Empty<(int, ConnectProvider)>());

    private static Snapshot Build(IEnumerable<(int OrgId, ConnectProvider P)> custom)
    {
        var rows = custom.ToList();
        var platform = BuiltIn.Concat(rows.Where(r => r.OrgId == 0).Select(r => r.P)).ToList();
        var perOrg = rows.Where(r => r.OrgId != 0).GroupBy(r => r.OrgId)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<ConnectProvider>)g.Select(r => r.P).ToList());
        // Hosts are only an outbound allow-list; the URL always comes from a provider already resolved for the
        // caller's org, so one org's hosts being listed here does not let another org reach them.
        var hosts = platform.Concat(rows.Where(r => r.OrgId != 0).Select(r => r.P))
            .SelectMany(p => new[] { p.TokenUrl, p.RevokeUrl })
            .Where(u => u != null).Select(u => new Uri(u!).Host).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return new Snapshot(platform, perOrg, hosts);
    }

    public static void ReplaceCustom(IEnumerable<(int OrgId, ConnectProvider P)> custom) => _snap = Build(custom);

    /// <summary>Platform view: built-ins + the super admin's custom providers.</summary>
    public static IReadOnlyList<ConnectProvider> All => _snap.Platform;

    /// <summary>What organization <paramref name="orgId"/> may use: platform view plus that org's own providers (0 = platform only).</summary>
    public static IReadOnlyList<ConnectProvider> ForOrg(int orgId)
    {
        var s = _snap;
        return orgId != 0 && s.PerOrg.TryGetValue(orgId, out var own) ? s.Platform.Concat(own).ToList() : s.Platform;
    }

    public static ConnectProvider? Find(string? id, int orgId = 0)
    {
        if (id == null) return null;
        var s = _snap;
        // An org's own definition wins, but the validator refuses ids that clash with built-in/platform ones.
        if (orgId != 0 && s.PerOrg.TryGetValue(orgId, out var own) && own.FirstOrDefault(p => p.Id == id) is { } mine) return mine;
        return s.Platform.FirstOrDefault(p => p.Id == id);
    }

    public static IEnumerable<string> Groups => _snap.Platform.Select(p => p.Group).Distinct();

    public static IEnumerable<string> GroupsFor(int orgId) => ForOrg(orgId).Select(p => p.Group).Distinct();

    public static string GroupName(string group) => group switch
    {
        "google" => "Google", "microsoft" => "Microsoft", "slack" => "Slack",
        "github" => "GitHub (device flow, no secret)", "spotify" => "Spotify", "zoom" => "Zoom", _ => group
    };

    /// <summary>Only hosts that appear in the provider table (built-in or admin-added) may be called server-to-server.</summary>
    public static bool IsAllowedHost(string host) => _snap.Hosts.Contains(host);
}
