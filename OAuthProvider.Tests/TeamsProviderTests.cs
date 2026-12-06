using Xunit;
using OAuthProviderV2.Services.Connect;

namespace OAuthProvider.Tests;

public class TeamsProviderTests
{
    [Fact]
    public void Teams_shares_the_microsoft_app_but_uses_the_work_or_school_authority()
    {
        var t = ConnectCatalog.BuiltIn.Single(p => p.Id == "microsoft-teams");
        Assert.Equal("microsoft", t.Group);                                   // same client id/secret as the other Microsoft services
        Assert.Equal(ProviderKind.Relay, t.Kind);
        Assert.Equal("https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize", t.AuthorizeUrl);
        Assert.Equal("https://login.microsoftonline.com/organizations/oauth2/v2.0/token", t.TokenUrl);
        Assert.Equal("offline_access User.Read OnlineMeetings.ReadWrite", t.Scopes);
        Assert.Contains(("prompt", "select_account"), t.ExtraAuthorizeParams);
        Assert.False(t.TokenBasicAuth);
    }

    [Fact]
    public void Existing_microsoft_services_keep_the_common_authority()
    {
        foreach (var id in new[] { "microsoft", "microsoft-calendar", "microsoft-onedrive" })
            Assert.Contains("/common/", ConnectCatalog.BuiltIn.Single(p => p.Id == id).AuthorizeUrl);
    }

    [Fact]
    public void Provider_ids_are_unique_and_the_microsoft_host_is_allowed()
    {
        Assert.Equal(ConnectCatalog.BuiltIn.Count, ConnectCatalog.BuiltIn.Select(p => p.Id).Distinct().Count());
        Assert.True(ConnectCatalog.IsAllowedHost("login.microsoftonline.com"));
    }
}
