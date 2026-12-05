# Friend connect broker: what to add to the OAuthProvider project

Audience: the developer adding a **Connections** module to the OAuthProvider (ASP.NET, `console.chougale.com`).
Friend side (the self-hosted assistant) is built separately against exactly this contract. Nothing below needs changes in Friend to be tested: you can drive the broker with curl and a browser.

## 1. Why this exists

Today every Friend install signs in to Google, Microsoft, Slack and so on with a client ID that ships inside Friend, returning to that person's own `127.0.0.1`. Google, Microsoft and Slack cannot verify an app that returns to millions of different local addresses, so strangers get "Access blocked (403 access_denied)".

The fix: **one registered app per service, hosted on one HTTPS address you control**. A person presses Connect in Friend, Friend sends them to the broker, the broker runs the service's sign-in with your client ID and secret, and hands the resulting tokens to that person's Friend once. The broker keeps no one's tokens.

- Default broker in Friend: `https://console.chougale.com` (a URL only; no secret ships in Friend any more).
- A company that self-hosts Friend runs its own copy of this module and sets Friend's `oauth.broker.url` to it.
- The existing "Use my own app" path in Friend stays and wins over the broker.

## 2. What the module must do

Mount everything under `/connect` so it never clashes with the existing `/authorize`, `/token`, `/userinfo`, `/revoke`. HTTPS only. JSON in and out. No cookies, no CORS (Friend's server calls it; browsers only follow redirects).

### 2.1 Endpoints

| # | Method and path | Purpose |
|---|---|---|
| 1 | `GET /connect/v1/providers` | List what is configured. Public. Returns `[{ "id", "name", "kind": "relay" \| "device", "ready": true, "clientId"? }]`. `clientId` only for `device` providers (public by nature). Never a secret. `ready` is false when no client ID/secret is saved or the provider is switched off. |
| 2 | `GET /connect/v1/start/{provider}?challenge=…&return=…&state=…` | Begin a sign-in. `provider` is a Friend service id (table in section 3). `challenge` = base64url SHA-256 of a verifier Friend keeps (PKCE, S256 mandatory). `return` = where to send the browser afterwards. `state` = opaque value from Friend, echoed back. The broker makes its own state and its own PKCE pair for the upstream service, stores them for 10 minutes, then `302`s to the service's authorize URL using **its** client ID, its callback URL (section 3) and the provider's fixed scopes and extra parameters. |
| 3 | `GET /connect/callback/{group}` | The service's return address. `group` is the credential group (`google`, `microsoft`, `slack`, `spotify`, `zoom`). Looks the broker state up (single use), exchanges the code with the client secret, normalises the answer (section 2.3), stores a **handoff** record and `302`s the browser to `return?handoff=<id>&state=<friend state>`. On a refusal or error it redirects to `return?error=access_denied&state=…` (or `error=failed`). Never show a stack trace. |
| 4 | `POST /connect/v1/claim` body `{ "handoff": "…", "verifier": "…" }` | Friend's server trades the handoff for the tokens. Check `base64url(sha256(verifier)) == challenge` stored at start. Return the normalised tokens (2.3), then **delete the record**. Wrong verifier, unknown, used or expired: the same `400 {"error":"invalid_handoff"}` (do not say which). |
| 5 | `POST /connect/v1/refresh` body `{ "provider": "…", "refreshToken": "…" }` | Renew an access token using the broker's secret. On success `{ "accessToken", "refreshToken"?, "expiresIn" }`. If the service says `invalid_grant`, `invalid_client` or `unauthorized_client`, return `400 {"error":"invalid_grant"}` so Friend marks the sign-in as needing reconnect. Any other upstream failure: `502 {"error":"upstream"}` (Friend retries later). |
| 6 | `POST /connect/v1/revoke` body `{ "provider": "…", "token": "…" }` | Best-effort revoke at the service where it has a revoke URL. Always `204`. |

### 2.2 Return address allowlist (no open redirect)

`return` must be one of:
- `http://127.0.0.1:{port}/api/oauth/broker/return`
- `http://localhost:{port}/api/oauth/broker/return`
- `https://{any host}/api/oauth/broker/return`

Exact path match, no extra query string, no userinfo, `{port}` 1024–65535. Anything else: `400`, and do not redirect. The only thing that travels in that URL is the one-time handoff id, which is useless without Friend's verifier.

### 2.3 Normalised token answer (from `claim`)

```json
{
  "accessToken": "…",
  "refreshToken": "… or omitted",
  "expiresIn": 3600,
  "scopes": ["…"],
  "account": "name@example.com or login or team name, a label only, or omitted"
}
```

Per-service details the broker must absorb so Friend sees one shape:
- **Slack**: the person's token is under `authed_user` (not top level); a refusal can be HTTP 200 with `ok:false`. The scope parameter is `user_scope`, comma-separated.
- **Google and Microsoft**: take the email for `account` from the `id_token` (`email`, or `preferred_username`). Label only, never trusted.
- **GitHub, and any answer with no `expires_in` and no refresh token**: omit `expiresIn`; Friend treats it as long-lived.
- If the service does not return `scope`, return the configured scopes.

### 2.4 Device-flow providers (GitHub)

No relay and no secret. `GET /providers` returns GitHub with `kind: "device"` and its public `clientId`; Friend runs GitHub's device flow itself (`/login/device/code`, then polls `/login/oauth/access_token`). The OAuth App must have **Device Flow enabled**.

## 3. Providers: everything Friend uses, and what to register

Register **one app per credential group**. Friend service ids (left) map to a group. Several Friend services share one group and one client ID, with different scopes per service.

| Friend id | Group | Authorize URL | Token URL | Revoke URL | Scopes (exact) | Extra authorize params |
|---|---|---|---|---|---|---|
| `google` | google | `https://accounts.google.com/o/oauth2/v2/auth` | `https://oauth2.googleapis.com/token` | `https://oauth2.googleapis.com/revoke` | `openid email https://mail.google.com/` | `access_type=offline`, `prompt=consent`, `include_granted_scopes=true` |
| `google-calendar` | google | same | same | same | `openid email https://www.googleapis.com/auth/calendar` | same |
| `google-drive` | google | same | same | same | `openid email https://www.googleapis.com/auth/drive.readonly` | same |
| `microsoft` | microsoft | `https://login.microsoftonline.com/common/oauth2/v2.0/authorize` | `https://login.microsoftonline.com/common/oauth2/v2.0/token` | none | `openid email profile offline_access https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send` | `prompt=select_account` |
| `microsoft-calendar` | microsoft | same | same | none | `openid email profile offline_access https://graph.microsoft.com/Calendars.ReadWrite` | `prompt=select_account` |
| `microsoft-onedrive` | microsoft | same | same | none | `openid email profile offline_access https://graph.microsoft.com/Files.Read` | `prompt=select_account` |
| `slack` | slack | `https://slack.com/oauth/v2/authorize` | `https://slack.com/api/oauth.v2.access` | `https://slack.com/api/auth.revoke` | user scopes: `channels:read channels:history chat:write users:read search:read` (sent as `user_scope`, comma-separated) | none |
| `github` | github | device flow | `https://github.com/login/oauth/access_token` | none | `read:user repo` | device flow, no callback |
| `spotify` | spotify | `https://accounts.spotify.com/authorize` | `https://accounts.spotify.com/api/token` | none | `user-read-private user-read-email streaming user-modify-playback-state user-read-playback-state playlist-read-private` | none |
| `zoom` | zoom | `https://zoom.us/oauth/authorize` | `https://zoom.us/oauth/token` | none | set inside the Zoom app (Friend sends none); Friend calls `GET https://api.zoom.us/v2/users/me` and `POST https://api.zoom.us/v2/users/me/meetings`, so the app needs the scopes that allow those two | none |

Broker rules for all `relay` providers: always send `response_type=code`, `client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method=S256` (the broker's own PKCE pair to the service), and the scopes above. Scopes are fixed by broker config; Friend does not send its own.

### 3.1 What to create and register at each service

Use these callback URLs (one per group, the service id is kept in the broker state, not in the URL):

| Group | Redirect URI to register |
|---|---|
| google | `https://console.chougale.com/connect/callback/google` |
| microsoft | `https://console.chougale.com/connect/callback/microsoft` |
| slack | `https://console.chougale.com/connect/callback/slack` |
| spotify | `https://console.chougale.com/connect/callback/spotify` |
| zoom | `https://console.chougale.com/connect/callback/zoom` |
| github | none (device flow) |

**Google (Google Cloud project):** OAuth client type *Web application* with a client secret. Enable the Gmail API, Google Calendar API and Google Drive API. The OAuth consent screen must list the three scopes above and the privacy-policy and home-page links on `chougale.com`. Until Google verifies the app, publish it "In production" (shows an unverified warning, 100-user cap) or keep it in Testing with listed test users (7-day token expiry). `https://mail.google.com/` is a *restricted* scope: full removal of the warning needs Google's verification and security assessment. Calendar is *sensitive*; Drive read-only is *restricted*.

**Microsoft (Entra ID app registration):** account types "any organisation directory and personal Microsoft accounts". Platform *Web* with the redirect above and a client secret (broker is a confidential client). API permissions (delegated): `IMAP.AccessAsUser.All` and `SMTP.Send` (Office 365 Exchange Online), `Calendars.ReadWrite` and `Files.Read` (Microsoft Graph), `offline_access`, `openid`, `email`, `profile`. Some work tenants require admin consent for IMAP.

**Slack:** create a Slack app, add the redirect URL, add the five *User Token Scopes*. Slack only accepts `https` redirects, which this design satisfies. Distribution must be activated for other workspaces to install it.

**GitHub:** an OAuth App (not a GitHub App) with **Enable Device Flow** ticked. Only the client ID is used; no secret.

**Spotify:** an app in the Spotify developer dashboard with the redirect above. Check Spotify's current rules: a new app is in *development mode* and only allows users who are added to its allow-list, until Spotify grants extended access.

**Zoom:** a Zoom OAuth app with the redirect above. Zoom's token endpoint expects HTTP Basic client authentication; the broker handles that. Check Zoom's current rules for letting accounts other than your own authorise an unpublished app.

Not routed through the broker: MCP connectors (each MCP server registers Friend itself dynamically) and Friend's A2A server login. Leave those as they are.

## 4. Admin screen, storage, security

**Admin (super admin only):** a Connections page to add/edit each group: client ID, client secret (write-only, shown once, never read back), enabled switch. The provider table in section 3 is **code or seeded config, not typed by hand**; the admin only supplies IDs and secrets and can switch a provider off. Show the redirect URI to register next to each group, with a copy button.

**Storage:** secrets encrypted at rest (AES-GCM, key from an environment variable that is not in the database). Handoff records: store only a hash of the handoff id, the S256 challenge, the encrypted tokens and an expiry. Lifetime at most 120 seconds, deleted on claim and by a purge job every minute. The OAuth `state` records (10 minutes) are single-use.

**Never log or audit:** tokens, codes, verifiers, handoff ids, secrets. Audit only: time, provider, outcome (started, connected, refused, failed, refreshed, revoked) and a coarse count. Do not store the account label.

**Limits (per IP, return `429` with `Retry-After`):** start 20/minute, claim 20/minute, refresh 60/minute, providers 60/minute. Put these through the existing WAF/rate-limit middleware. Request bodies at most 4 KB.

**Hardening:** reject non-HTTPS in production; fixed-time comparison on the verifier; a short upstream timeout (20 s) and no redirects followed on server-to-server calls; upstream calls only to the hosts in the provider table; all failures to the browser are redirects with `error=` and no detail.

**Housekeeping in the existing repo:** the Quickstart ships a default Super Admin password. Change it and force a reset on first login before this goes on a public host.

## 5. Acceptance tests

1. `providers` lists only what has an ID/secret saved, with `ready:true`, and no secret anywhere in the answer.
2. `start` with a bad `return` (wrong host path, extra query, port 80, `javascript:`) answers 400 and never redirects.
3. Full Google round trip against a test Google app: `start` redirects to Google with the broker's client ID and callback; after consent the browser lands on `return?handoff=…&state=…`; `claim` with the right verifier returns tokens; a second `claim` fails with the same 400 as a wrong verifier.
4. A handoff older than 120 seconds cannot be claimed.
5. `refresh` with a revoked refresh token answers `400 invalid_grant`; with the service unreachable answers 502.
6. Slack answer with the token under `authed_user` is normalised; GitHub (no `expires_in`) omits `expiresIn`.
7. No log line, audit row or error text contains a token, code, verifier or secret (grep the test output).
8. Rate limits trip at the stated numbers.

## 6. Prompt to paste to the developer (or their AI assistant)

> You are adding a **Connections module** to our ASP.NET OAuthProvider project (it is deployed with Docker at `https://console.chougale.com`). Read `BROKER-SPEC.md` in full first; it is the contract. Do not change the existing `/authorize`, `/token`, `/userinfo`, `/revoke` behaviour.
>
> Build, under the `/connect` path: the six endpoints in section 2.1 (providers, start, callback, claim, refresh, revoke); the return-address allowlist in 2.2; the normalised token answer in 2.3; device-flow listing for GitHub in 2.4. Provider definitions are the table in section 3, seeded as configuration. Add a super-admin **Connections** page (section 4) to save each group's client ID and secret (write-only, encrypted at rest with a key from an environment variable), switch a provider off, and show the redirect URI to register. Add EF Core migrations for the group settings, the OAuth state records and the handoff records. Apply the storage, logging, rate-limit and hardening rules in section 4. Add an integration test project covering every item in section 5, using a fake upstream OAuth server for the service calls. Update the Dockerfile/compose and the Quickstart with the new environment variables (`CONNECT_DATA_KEY` and any others) and replace the default Super Admin password with a forced first-login reset.
>
> Constraints: tokens, codes, verifiers, handoff ids and secrets must never appear in logs, audit rows, exception messages or responses other than the one `claim`/`refresh` answer that carries them. Return one generic `invalid_handoff` for every claim failure. Do not add cookies or CORS to `/connect`. Keep the provider table in code or seeded config so new services can be added without a schema change.
>
> Deliver: the code, migrations, tests passing, and a short `CONNECT.md` listing the exact environment variables and the redirect URIs to register at each service.

## 7. What Friend does on its side (for reference; built by us)

- New setting `oauth.broker.url`, default `https://console.chougale.com`, editable on the Connectors screen and by the assistant. A company points it at its own broker.
- Order for each service: the owner's own saved app ("Use my own app") first, then the broker. The built-in client IDs and secrets are removed from Friend's code.
- Connect opens `{broker}/connect/v1/start/{id}` with a fresh PKCE challenge and Friend's return address `…/api/oauth/broker/return`; on return Friend's server calls `claim`, stores the tokens in its own vault as it does now, renews through `refresh` and signs out through `revoke`.
- GitHub keeps the device flow, with its client ID read from `GET /connect/v1/providers`.
- A broker that is unreachable, or a service marked not ready, shows as "not set up on this broker" with the reason; nothing falls back silently to a shipped secret.
