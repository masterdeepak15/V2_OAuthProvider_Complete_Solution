using System.Text.RegularExpressions;
using OAuthProviderV2.Models;

namespace OAuthProviderV2.Services.OrgSignIn;

/// <summary>Pure rules for an organization's sign-up policy (no I/O, unit-testable).</summary>
public static class SignupPolicy
{
    public const int MaxDomains = 20;

    private static readonly Regex Domain = new(
        @"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", RegexOptions.Compiled);

    /// <summary>Parses "a.com, b.org" (commas, spaces, semicolons, newlines) into normalized domains.</summary>
    public static bool TryParseDomains(string? raw, out List<string> domains, out string? error)
    {
        error = null;
        domains = new List<string>();
        foreach (var part in (raw ?? "").Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var d = part.Trim().TrimStart('@').ToLowerInvariant().TrimEnd('.');
            if (d.Length is 0 or > 100 || !Domain.IsMatch(d)) { error = $"'{part}' is not a valid domain (example: acme.com)."; return false; }
            if (!domains.Contains(d)) domains.Add(d);
        }
        if (domains.Count > MaxDomains) { error = $"At most {MaxDomains} domains."; return false; }
        return true;
    }

    /// <summary>The part after the last '@', lowercased; null when the address is not usable.</summary>
    public static string? DomainOf(string? email)
    {
        if (string.IsNullOrWhiteSpace(email) || email.Length > 256) return null;
        var at = email.LastIndexOf('@');
        if (at <= 0 || at == email.Length - 1 || email.Count(c => c == '@') != 1) return null;
        return email[(at + 1)..].Trim().ToLowerInvariant();
    }

    /// <summary>May a person with this (verified) email create a NEW account in the organization?</summary>
    public static bool MayCreateAccount(Organization org, string email)
    {
        switch (org.SignupMode)
        {
            case SignupModes.Open:
                return true;
            case SignupModes.AllowedDomains:
                var domain = DomainOf(email);
                if (domain == null || !TryParseDomains(org.AllowedEmailDomains, out var allowed, out _)) return false;
                return allowed.Contains(domain);          // exact match: sub-domains are not implied
            default:
                return false;                              // InviteOnly (and anything unknown) fails closed
        }
    }
}
