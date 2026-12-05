namespace OAuthProviderV2.Models;

/// <summary>
/// Client ID / encrypted secret for one credential group (google, microsoft, ...).
/// Scoped per organization: <see cref="OrganizationId"/> 0 is the platform's own setting (Friend, super admin),
/// anything else belongs to exactly one organization and is never visible to another.
/// </summary>
public class ConnectGroupSetting
{
    public int OrganizationId { get; set; }                     // PK part 1 (0 = platform)
    public string Group { get; set; } = string.Empty;          // PK part 2
    public string? ClientId { get; set; }
    public string? EncryptedSecret { get; set; }                // AES-GCM, base64; never read back to UI
    public bool Enabled { get; set; } = true;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>Broker-side OAuth state for an in-flight sign-in (single use, 10 minutes).</summary>
public class ConnectState
{
    public string StateHash { get; set; } = string.Empty;       // PK: sha256(state) hex
    public int OrganizationId { get; set; }                     // 0 = platform; the callback re-resolves credentials for this org
    public string Provider { get; set; } = string.Empty;
    public string FriendChallenge { get; set; } = string.Empty;
    public string ReturnUrl { get; set; } = string.Empty;
    public string FriendState { get; set; } = string.Empty;
    public string EncryptedUpstreamVerifier { get; set; } = string.Empty;
    public DateTime ExpiresAt { get; set; }
}

/// <summary>One-time handoff of tokens to the user's Friend instance (max 120 s).</summary>
public class ConnectHandoff
{
    public string HandoffHash { get; set; } = string.Empty;     // PK: sha256(handoff id) hex
    public string Challenge { get; set; } = string.Empty;
    public string EncryptedTokens { get; set; } = string.Empty;
    public DateTime ExpiresAt { get; set; }
}

/// <summary>Minimal audit: time, provider, outcome. No account labels, IPs or secrets.</summary>
public class ConnectEvent
{
    public long Id { get; set; }
    public int OrganizationId { get; set; }                     // 0 = platform
    public DateTime At { get; set; } = DateTime.UtcNow;
    public string Provider { get; set; } = string.Empty;
    public string Outcome { get; set; } = string.Empty;         // started|connected|refused|failed|refreshed|revoked
}

/// <summary>
/// A provider added from the console (extends the built-in table; see ConnectCatalog).
/// <see cref="OrganizationId"/> 0 = added by the super admin for the platform; otherwise it belongs to one organization.
/// </summary>
public class ConnectCustomProvider
{
    public int OrganizationId { get; set; }                     // PK part 1 (0 = platform)
    public string Id { get; set; } = string.Empty;              // PK part 2, slug: friend service id
    public string Name { get; set; } = string.Empty;
    public string Group { get; set; } = string.Empty;           // credential group (client id/secret live in ConnectGroupSetting)
    public string AuthorizeUrl { get; set; } = string.Empty;
    public string TokenUrl { get; set; } = string.Empty;
    public string? RevokeUrl { get; set; }
    public string Scopes { get; set; } = string.Empty;          // space separated, as in the spec table
    public string ScopeParam { get; set; } = "scope";           // scope | user_scope | ...
    public string ScopeSeparator { get; set; } = " ";           // " " or ","
    public string? ExtraAuthorizeParams { get; set; }           // "access_type=offline&prompt=consent"
    public bool TokenBasicAuth { get; set; }                    // client auth via HTTP Basic (Zoom style)
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}
