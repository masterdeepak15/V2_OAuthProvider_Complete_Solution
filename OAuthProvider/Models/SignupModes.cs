namespace OAuthProviderV2.Models;

/// <summary>Who may create a new account in an organization by signing in with Google.</summary>
public static class SignupModes
{
    /// <summary>Only people the org admin already invited (default: nothing opens up by accident).</summary>
    public const string InviteOnly = "InviteOnly";
    /// <summary>Anyone whose verified email is on one of the org's allowed domains.</summary>
    public const string AllowedDomains = "AllowedDomains";
    /// <summary>Anyone with a verified Google email (outsiders welcome).</summary>
    public const string Open = "Open";

    public static readonly string[] All = { InviteOnly, AllowedDomains, Open };
    public static bool IsValid(string? mode) => mode != null && All.Contains(mode);
}
