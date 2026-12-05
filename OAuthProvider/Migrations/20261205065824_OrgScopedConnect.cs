using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace OAuthProviderV2.Migrations
{
    /// <inheritdoc />
    public partial class OrgScopedConnect : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropPrimaryKey(
                name: "PK_ConnectGroupSettings",
                table: "ConnectGroupSettings");

            migrationBuilder.DropPrimaryKey(
                name: "PK_ConnectCustomProviders",
                table: "ConnectCustomProviders");

            migrationBuilder.AddColumn<bool>(
                name: "BrokerEnabled",
                table: "Organizations",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "CustomProvidersEnabled",
                table: "Organizations",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "FederatedLoginEnabled",
                table: "Organizations",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<int>(
                name: "OrganizationId",
                table: "ConnectStates",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<int>(
                name: "OrganizationId",
                table: "ConnectGroupSettings",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<int>(
                name: "OrganizationId",
                table: "ConnectEvents",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<int>(
                name: "OrganizationId",
                table: "ConnectCustomProviders",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddPrimaryKey(
                name: "PK_ConnectGroupSettings",
                table: "ConnectGroupSettings",
                columns: new[] { "OrganizationId", "Group" });

            migrationBuilder.AddPrimaryKey(
                name: "PK_ConnectCustomProviders",
                table: "ConnectCustomProviders",
                columns: new[] { "OrganizationId", "Id" });

            migrationBuilder.CreateIndex(
                name: "IX_ConnectEvents_OrganizationId_At",
                table: "ConnectEvents",
                columns: new[] { "OrganizationId", "At" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropPrimaryKey(
                name: "PK_ConnectGroupSettings",
                table: "ConnectGroupSettings");

            migrationBuilder.DropIndex(
                name: "IX_ConnectEvents_OrganizationId_At",
                table: "ConnectEvents");

            migrationBuilder.DropPrimaryKey(
                name: "PK_ConnectCustomProviders",
                table: "ConnectCustomProviders");

            migrationBuilder.DropColumn(
                name: "BrokerEnabled",
                table: "Organizations");

            migrationBuilder.DropColumn(
                name: "CustomProvidersEnabled",
                table: "Organizations");

            migrationBuilder.DropColumn(
                name: "FederatedLoginEnabled",
                table: "Organizations");

            migrationBuilder.DropColumn(
                name: "OrganizationId",
                table: "ConnectStates");

            migrationBuilder.DropColumn(
                name: "OrganizationId",
                table: "ConnectGroupSettings");

            migrationBuilder.DropColumn(
                name: "OrganizationId",
                table: "ConnectEvents");

            migrationBuilder.DropColumn(
                name: "OrganizationId",
                table: "ConnectCustomProviders");

            migrationBuilder.AddPrimaryKey(
                name: "PK_ConnectGroupSettings",
                table: "ConnectGroupSettings",
                column: "Group");

            migrationBuilder.AddPrimaryKey(
                name: "PK_ConnectCustomProviders",
                table: "ConnectCustomProviders",
                column: "Id");
        }
    }
}
