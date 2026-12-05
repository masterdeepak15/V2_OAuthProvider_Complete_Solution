using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace OAuthProviderV2.Migrations
{
    /// <inheritdoc />
    public partial class OrgSignupPolicy : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "AllowedEmailDomains",
                table: "Organizations",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "GoogleLoginEnabled",
                table: "Organizations",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "SignupMode",
                table: "Organizations",
                type: "TEXT",
                nullable: false,
                defaultValue: "InviteOnly");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "AllowedEmailDomains",
                table: "Organizations");

            migrationBuilder.DropColumn(
                name: "GoogleLoginEnabled",
                table: "Organizations");

            migrationBuilder.DropColumn(
                name: "SignupMode",
                table: "Organizations");
        }
    }
}
