# Connect broker (`/connect`)

Implements `Docs/BROKER-SPEC.md`. Deployed at `https://console.chougale.com`.

## Environment variables

| Variable (compose `.env`) | App setting | Purpose |
|---|---|---|
| `OAUTH_DOMAIN` | `Jwt__Issuer=https://$OAUTH_DOMAIN` | Public host. Also the base of the callback URLs (override with `Connect__PublicBaseUrl`). |
| `CONNECT_DATA_KEY` | `Connect__DataKey` | **Required.** base64 of 32 bytes (`openssl rand -base64 32`). AES-GCM key for client secrets and handoff tokens. Not in the DB. Losing/changing it means re-entering secrets in the admin page. |
| `JWT_SIGNING_KEY` | `Jwt__SigningKey` | Required, >= 32 chars (existing provider tokens). |
| `SUPERADMIN_EMAIL` / `SUPERADMIN_PASSWORD` | `SuperAdmin__Email/Password` | First-run super admin. **Forced to change the password at first login.** |
| (optional) | `Connect__RequireHttps` | Defaults to true outside Development. |

## First-time setup

1. `cp .env.example .env`, fill the values, `docker compose up -d --build`. The app listens on `127.0.0.1:${APP_PORT}` (default 8085, plain HTTP). Point the Cloudflare tunnel's public hostname `console.chougale.com` at `http://localhost:8085`. Cloudflare terminates TLS; `Connect__AssumeHttps=true` makes the app treat requests as HTTPS. Do not publish the port on a public interface.
2. Sign in at `https://console.chougale.com` as the super admin and set a new password when asked.
3. Open **Connections** (`/super/connections`). For each group paste Client ID and Client secret, tick Enabled, Save. Secrets are write-only.

## Redirect URIs to register

| Group | Redirect URI |
|---|---|
| google | `https://console.chougale.com/connect/callback/google` |
| microsoft | `https://console.chougale.com/connect/callback/microsoft` |
| slack | `https://console.chougale.com/connect/callback/slack` |
| spotify | `https://console.chougale.com/connect/callback/spotify` |
| zoom | `https://console.chougale.com/connect/callback/zoom` |
| github | none (OAuth App with **Device Flow** enabled; only the client ID is stored) |

Scopes and per-service app setup are in BROKER-SPEC section 3.

## Behaviour notes

- `GET /connect/v1/providers` lists providers that have credentials saved; `ready:false` means switched off. Unconfigured providers are omitted.
- A claim attempt burns the handoff whether or not the verifier is right (one try).
- Rate limits per IP: start 20/min, claim 20/min, refresh 60/min, providers 60/min (revoke/callback 60/min). They are in-memory, so per container.
- Audit (`ConnectEvents`): time, provider, outcome only. WAF rows for `/connect` never store the query string.
- Tests: `dotnet test` (OAuthProvider.Tests/ConnectBrokerTests.cs, fake upstream, no network).

## Adding providers from the console

Super admin: **Connections > + Add provider**. Fields: id (the Friend service id), name, credential group, authorize / token / revoke URLs, scopes, scope parameter name and separator, extra authorize parameters (`key=value&key2=value2`), and whether the token endpoint wants HTTP Basic client auth. Then enter the group's client ID and secret in the credentials card and register the shown redirect URI at the service.

Safety rules enforced on save: https only, no credentials in URLs, token/revoke hosts must be public DNS names (no IPs, `localhost`, `.internal`, `.local`), extra parameters cannot override `client_id`, `redirect_uri`, `state`, `scope` or PKCE, ids cannot clash with built-in providers, and a provider that joins a **built-in** group (e.g. `google`) may only use that service's own hosts, so a shared secret can never be sent elsewhere. Outbound calls also refuse private/loopback/link-local addresses at connect time (DNS rebinding).
Built-in providers are read-only. Deleting a custom provider takes effect immediately.

# OAuth provider hardening (this release)

- **PKCE is mandatory** on `/authorize` and `/token`: S256 only (`plain` removed), 43-128 char verifier, constant-time compare. Discovery advertises `["S256"]`.
- **Client authentication is enforced**: confidential clients must present their secret for `authorization_code`, `refresh_token` and `client_credentials` (previously the secret was never checked); public clients rely on PKCE and cannot use `client_credentials`.
- **DPoP (RFC 9449)**: send a `DPoP` proof header to `/token` to get `token_type: DPoP` tokens bound to your key (`cnf.jkt`); refresh tokens are bound too. `/userinfo` then requires `Authorization: DPoP <token>` plus a fresh proof with `ath`. Algorithms: ES256, RS256, PS256. Proof checks: `typ`, algorithm allow-list, public-only `jwk`, `htm`, `htu` (built from the configured issuer, not the Host header), `iat` window, one-time `jti`. Per client, **Require DPoP** (client detail > Token Security) makes proofs mandatory.
- Auth codes are single-use atomically; reuse of a rotated refresh token revokes that user+client's refresh tokens; revoked or expired access tokens are rejected by `/userinfo`.
- Dependencies: all known advisories cleared (MailKit/MimeKit 4.18.2, EF/Identity/JwtBearer 8.0.34, System.Text.Json 8.0.6, Microsoft.Extensions.Caching.Memory 8.0.1, SQLite native 2.1.14, System.IdentityModel.Tokens.Jwt 7.7.3). Re-check anytime: `dotnet list package --vulnerable --include-transitive`.

## Deploying from Docker Hub

CI (`.github/workflows/docker-publish.yml`) runs the tests and a vulnerable-package check, then publishes `linux/amd64` + `linux/arm64` images to `<DOCKERHUB_USERNAME>/oauth-provider` on every push to `main` (`latest` and `sha-<short>`) and on tags `vX.Y.Z` (`X.Y.Z`, `X.Y`). Pull requests only run the tests.

On a server: copy `docker-compose.yml` and `.env.example` (as `.env`), set `OAUTH_IMAGE=<user>/oauth-provider:latest` plus the secrets, then `docker compose pull && docker compose up -d`. Pin a version tag (e.g. `:1.0.0`) instead of `latest` for repeatable deploys. Release: `git tag v1.0.0 && git push origin v1.0.0`.

## Organizations running their own app (multi-tenant)

Each organization can run its own sign-up and its own broker. You (super admin) grant services per organization
(**Super Admin → Organizations → Services**: *Broker*, *Custom providers*, *Google sign-in*; all off by default).
The org admin then configures everything for their own app under **Sign-in & Connections**. Users configure nothing.

**Sign up / sign in with Google (shared platform Google app)**
1. In Google Cloud Console create one OAuth client (type *Web*), consent screen *External* and **Published** (in *Testing* only
   100 listed users can sign in). Scopes `openid email profile` are not sensitive, so no Google verification review is needed.
2. Authorized redirect URI: `https://<OAUTH_DOMAIN>/signin-google`
3. Put the values in `.env` (`GOOGLE_LOGIN_CLIENT_ID`, `GOOGLE_LOGIN_CLIENT_SECRET`) and restart. Empty = feature off.
4. Grant an org *Google sign-in*; its admin switches it on and picks the sign-up mode:
   *Invitation only* (default), *Only these email domains* (exact domains), or *Anyone with a verified Google email*.

The button only appears for an app whose organization is entitled and has it on. Rules enforced in code: the Google email must be
verified; accounts are matched by Google's stable id; an existing unverified/invited account is linked and its old password is
removed; an email that belongs to another organization or to the platform admin is never linked; the org's user limit applies;
a new user is added as a member and assigned to the app's project so they can use it immediately.

**Org broker (their own provider credentials)**
The app passes its org slug: `GET /connect/v1/providers?org=<slug>`, `GET /connect/v1/start/<provider>?org=<slug>&…`,
and `"org":"<slug>"` in the `refresh` / `revoke` bodies. Without `org` the platform broker (Friend) answers as before.
The browser is only sent back to a redirect URI registered on one of that organization's enabled OAuth clients.
Each org registers `https://<OAUTH_DOMAIN>/connect/callback/<group>` at its own provider. Client secrets are encrypted per
organization; blocking an org or revoking its entitlement switches it off immediately, even mid sign-in.

## Data, backups, restore

The database and cookie-protection keys live in the Docker volume `oauth_provider_data`. It is declared `external` in `docker-compose.yml`, so `docker compose down -v` never deletes it; create it once with `docker volume create oauth_provider_data`. (A plain host folder bind mount does not work: SQLite fails with "disk I/O error" on Windows-mounted folders.)

- Snapshot to `./backups` (safe while running): `./scripts/backup.sh`. Keep backups together with `.env` (`CONNECT_DATA_KEY` decrypts the saved client secrets, `JWT_SIGNING_KEY` signs tokens).
- Restore: `docker compose down`, then `docker run --rm -v oauth_provider_data:/data -v "$PWD/backups":/b alpine sh -c "rm -rf /data/* && tar xzf /b/<file>.tgz -C /data && chown -R 1654:1654 /data"`, then `docker compose up -d`.
- Only `docker volume rm oauth_provider_data` destroys the data.
