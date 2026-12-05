using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OAuthProviderV2.Models;

namespace OAuthProviderV2.Pages.Account;

[Authorize]
public class ChangePasswordModel : PageModel
{
    private readonly UserManager<ApplicationUser> _users;
    private readonly SignInManager<ApplicationUser> _signIn;

    public ChangePasswordModel(UserManager<ApplicationUser> users, SignInManager<ApplicationUser> signIn)
    { _users = users; _signIn = signIn; }

    public bool Forced { get; set; }
    public string? ErrorMessage { get; set; }

    public async Task OnGetAsync() => Forced = (await _users.GetUserAsync(User))?.MustChangePassword == true;

    public async Task<IActionResult> OnPostAsync(string? currentPassword, string? newPassword, string? confirmPassword)
    {
        var user = await _users.GetUserAsync(User);
        if (user == null) return Challenge();
        Forced = user.MustChangePassword;

        if (string.IsNullOrEmpty(currentPassword) || string.IsNullOrEmpty(newPassword))
        { ErrorMessage = "Fill in all fields."; return Page(); }
        if (newPassword != confirmPassword) { ErrorMessage = "Passwords do not match."; return Page(); }
        if (newPassword == currentPassword) { ErrorMessage = "Choose a password different from the current one."; return Page(); }

        var result = await _users.ChangePasswordAsync(user, currentPassword, newPassword);
        if (!result.Succeeded)
        {
            ErrorMessage = string.Join(" ", result.Errors.Select(e => e.Description));
            return Page();
        }
        user.MustChangePassword = false;
        await _users.UpdateAsync(user);
        await _signIn.RefreshSignInAsync(user);
        return Redirect("/");
    }
}
