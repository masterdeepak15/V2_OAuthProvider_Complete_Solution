using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace OAuthProviderV2.Migrations
{
    /// <inheritdoc />
    public partial class DpopAndCustomProviders : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "DpopJkt",
                table: "RefreshTokens",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "RequireDpop",
                table: "OAuthClients",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "DpopJkt",
                table: "AccessTokens",
                type: "TEXT",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "ConnectCustomProviders",
                columns: table => new
                {
                    Id = table.Column<string>(type: "TEXT", nullable: false),
                    Name = table.Column<string>(type: "TEXT", nullable: false),
                    Group = table.Column<string>(type: "TEXT", nullable: false),
                    AuthorizeUrl = table.Column<string>(type: "TEXT", nullable: false),
                    TokenUrl = table.Column<string>(type: "TEXT", nullable: false),
                    RevokeUrl = table.Column<string>(type: "TEXT", nullable: true),
                    Scopes = table.Column<string>(type: "TEXT", nullable: false),
                    ScopeParam = table.Column<string>(type: "TEXT", nullable: false),
                    ScopeSeparator = table.Column<string>(type: "TEXT", nullable: false),
                    ExtraAuthorizeParams = table.Column<string>(type: "TEXT", nullable: true),
                    TokenBasicAuth = table.Column<bool>(type: "INTEGER", nullable: false),
                    UpdatedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ConnectCustomProviders", x => x.Id);
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ConnectCustomProviders");

            migrationBuilder.DropColumn(
                name: "DpopJkt",
                table: "RefreshTokens");

            migrationBuilder.DropColumn(
                name: "RequireDpop",
                table: "OAuthClients");

            migrationBuilder.DropColumn(
                name: "DpopJkt",
                table: "AccessTokens");
        }
    }
}
