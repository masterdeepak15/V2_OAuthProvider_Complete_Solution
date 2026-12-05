using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace OAuthProviderV2.Migrations
{
    /// <inheritdoc />
    public partial class ConnectBroker : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "MustChangePassword",
                table: "AspNetUsers",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.CreateTable(
                name: "ConnectEvents",
                columns: table => new
                {
                    Id = table.Column<long>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    At = table.Column<DateTime>(type: "TEXT", nullable: false),
                    Provider = table.Column<string>(type: "TEXT", nullable: false),
                    Outcome = table.Column<string>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ConnectEvents", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "ConnectGroupSettings",
                columns: table => new
                {
                    Group = table.Column<string>(type: "TEXT", nullable: false),
                    ClientId = table.Column<string>(type: "TEXT", nullable: true),
                    EncryptedSecret = table.Column<string>(type: "TEXT", nullable: true),
                    Enabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    UpdatedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ConnectGroupSettings", x => x.Group);
                });

            migrationBuilder.CreateTable(
                name: "ConnectHandoffs",
                columns: table => new
                {
                    HandoffHash = table.Column<string>(type: "TEXT", nullable: false),
                    Challenge = table.Column<string>(type: "TEXT", nullable: false),
                    EncryptedTokens = table.Column<string>(type: "TEXT", nullable: false),
                    ExpiresAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ConnectHandoffs", x => x.HandoffHash);
                });

            migrationBuilder.CreateTable(
                name: "ConnectStates",
                columns: table => new
                {
                    StateHash = table.Column<string>(type: "TEXT", nullable: false),
                    Provider = table.Column<string>(type: "TEXT", nullable: false),
                    FriendChallenge = table.Column<string>(type: "TEXT", nullable: false),
                    ReturnUrl = table.Column<string>(type: "TEXT", nullable: false),
                    FriendState = table.Column<string>(type: "TEXT", nullable: false),
                    EncryptedUpstreamVerifier = table.Column<string>(type: "TEXT", nullable: false),
                    ExpiresAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ConnectStates", x => x.StateHash);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ConnectEvents_At",
                table: "ConnectEvents",
                column: "At");

            migrationBuilder.CreateIndex(
                name: "IX_ConnectHandoffs_ExpiresAt",
                table: "ConnectHandoffs",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_ConnectStates_ExpiresAt",
                table: "ConnectStates",
                column: "ExpiresAt");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ConnectEvents");

            migrationBuilder.DropTable(
                name: "ConnectGroupSettings");

            migrationBuilder.DropTable(
                name: "ConnectHandoffs");

            migrationBuilder.DropTable(
                name: "ConnectStates");

            migrationBuilder.DropColumn(
                name: "MustChangePassword",
                table: "AspNetUsers");
        }
    }
}
