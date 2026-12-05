# Developer guide: sign-up / login, provider broker, device key

For developers who add this provider to their own app (for example an npm app). Examples use Node 18+ with only
built-in modules (`node:crypto`, `fetch`). Replace `https://console.chougale.com` with your provider's address.

```
ISSUER = https://console.chougale.com
```

## 0. Who does what

| Who | What |
|---|---|
| **Platform admin** | Grants your organization the services you need: *Broker*, *Custom providers*, *Google sign-in*. |
| **Org admin** | Creates the project and OAuth client, registers redirect URIs, chooses the sign-up mode, switches Google on, enters provider credentials (Sign-in & Connections page). |
| **Developer (you)** | Adds the login redirect + token exchange to the app, and optionally calls the broker. Users configure nothing. |

Users sign up and sign in on the provider's own page. You never build a login or sign-up form and never see a password.

## 1. One-time setup (org admin)

1. **Projects → create a project** for the app.
2. **OAuth Clients → create a client** in that project.
   - **Type:** *public* for browser/mobile/CLI apps that cannot keep a secret (PKCE only); *confidential* for a server that can (it also sends `client_secret`).
   - **Redirect URIs:** the exact callback URL(s) of your app, e.g. `https://maya.example.com/auth/callback`. Exact match, no wildcards.
   - **CORS origins:** only if the browser calls `/token` directly (e.g. `https://maya.example.com`).
   - **Allowed scopes:** `openid profile email offline_access` as needed.
   - Optional **Require DPoP** (section 4).
3. Note the **client id** (and the secret, shown once, for confidential clients).
4. **Sign-in & Connections:** choose who may sign up (see 2.3), switch on Google, note your **organization slug**.
5. **Users:** invite people, or let them sign up per the mode you chose. A user needs to be a member of the org and assigned to the app's project to use it; people who sign up through Google are added to the app's project automatically.

## 2. Sign-up and login (OAuth 2.0 authorization code + PKCE)

| Endpoint | URL |
|---|---|
| Discovery | `ISSUER/.well-known/openid-configuration` |
| Authorize | `ISSUER/authorize` |
| Token | `ISSUER/token` |
| User info | `ISSUER/userinfo` |
| Revoke | `ISSUER/revoke` |

**PKCE with `S256` is mandatory** (a plain challenge or no challenge is rejected).

### 2.1 Flow

1. Your app creates `state`, a PKCE `verifier` and its `challenge`, remembers them, and redirects the browser to `/authorize`.
2. The user signs in (or signs up, or continues with Google) on the provider's page and approves the consent screen.
3. The provider redirects to your `redirect_uri` with `?code=…&state=…`. Check `state` matches.
4. Your app POSTs the `code` + `verifier` to `/token` and receives tokens.
5. Call `/userinfo` to learn who signed in.

### 2.2 Code

```js
import crypto from 'node:crypto';
const ISSUER = 'https://console.chougale.com';
const CLIENT_ID = 'cl_xxxxxxxx';
const REDIRECT_URI = 'https://maya.example.com/auth/callback';
const b64url = (buf) => Buffer.from(buf).toString('base64url');

// Step 1: start login. Keep {state, verifier} in the user's session (server-side) until the callback.
export function startLogin() {
  const verifier = b64url(crypto.randomBytes(32));                                   // 43 chars
  const challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
  const state = b64url(crypto.randomBytes(16));
  const url = new URL(`${ISSUER}/authorize`);
  url.search = new URLSearchParams({
    response_type: 'code', client_id: CLIENT_ID, redirect_uri: REDIRECT_URI,
    scope: 'openid profile email offline_access', state,
    code_challenge: challenge, code_challenge_method: 'S256',
  });
  return { url: url.toString(), state, verifier };            // redirect the browser to url
}

// Step 4: in your callback route, after checking returnedState === savedState.
export async function finishLogin(code, verifier, clientSecret /* confidential clients only */) {
  const body = new URLSearchParams({
    grant_type: 'authorization_code', code, redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID, code_verifier: verifier,
    ...(clientSecret ? { client_secret: clientSecret } : {}),
  });
  const r = await fetch(`${ISSUER}/token`, { method: 'POST', body });
  if (!r.ok) throw new Error(`token: ${r.status} ${await r.text()}`);
  return r.json();   // { access_token, token_type, expires_in, scope, refresh_token }
}

// Step 5: who is this? Also the way to validate a token (see 2.4).
export async function whoAmI(accessToken) {
  const r = await fetch(`${ISSUER}/userinfo`, { headers: { Authorization: `Bearer ${accessToken}` } });
  if (!r.ok) return null;                      // 401 = expired, revoked or invalid
  return r.json();   // { sub, email, email_verified, given_name, family_name, name }
}

// Keep the user signed in without asking again.
export async function refresh(refreshToken, clientSecret) {
  const body = new URLSearchParams({
    grant_type: 'refresh_token', refresh_token: refreshToken, client_id: CLIENT_ID,
    ...(clientSecret ? { client_secret: clientSecret } : {}),
  });
  const r = await fetch(`${ISSUER}/token`, { method: 'POST', body });
  if (!r.ok) return null;                      // send the user through login again
  return r.json();                             // a NEW refresh_token: store it, drop the old one
}

// Logout.
export async function logout(tokens) {
  for (const token of [tokens.refresh_token, tokens.access_token]) {
    if (token) await fetch(`${ISSUER}/revoke`, { method: 'POST', body: new URLSearchParams({ token }) });
  }
  // ...then clear your own session/cookie.
}
```

### 2.3 What the user sees: sign-up modes

Set by the org admin, applied when someone signs in with Google for the first time:

| Mode | Who can create an account |
|---|---|
| **Invitation only** (default) | Only people the admin invited (they sign in by password or by Google with the invited email). |
| **Only these email domains** | Verified Google emails on the listed domains (exact domain). |
| **Anyone** | Any verified Google email, until the org's user limit. |

A new Google user becomes a member of the org and is assigned to the app's project, so the app works immediately. If sign-up is refused the user sees a message on the login page.

### 2.4 Tokens, validation, logout: what to know

- The access token is a signed JWT, but it is signed with the provider's own secret and there is **no public key endpoint**. **Do not try to verify it locally. Validate it by calling `/userinfo`** (a revoked or expired token returns 401). Cache the result for a short time if you call it often.
- Lifetimes are set per client (default: access 1 hour, refresh 30 days).
- **Refresh tokens rotate.** Every refresh returns a new one; store it. Replaying an old one revokes the whole token family, and the user must sign in again.
- There is **no redirect-style logout endpoint**. Logging out of your app = revoke the tokens (above) + clear your own session. The user stays signed in to the provider's own page until they sign out there.
- Requests are rate limited per IP and may be refused with `429`; back off and do not poll.

### 2.5 Common errors

| Symptom | Cause |
|---|---|
| `redirect_uri_mismatch` | The URL is not registered on the client exactly as sent. |
| Redirected back with `error=invalid_request` and a PKCE message | Missing `code_challenge` / `code_challenge_method=S256`. |
| `invalid_client` (401) at `/token` | Wrong client id, or a confidential client without/with a wrong secret. |
| `invalid_grant` | Code already used or expired, wrong `code_verifier`, or wrong `redirect_uri`. |
| Consent page says access denied | The user is not a member of the org / not assigned to the app's project. |
| Google button missing | The platform has not enabled Google sign-in for the org, or the org admin has not switched it on. |
| "Sign-up is by invitation only" | The org's mode is Invitation only and the email was not invited. |

## 3. Provider broker (let your users connect Google, Slack, Microsoft, … to your app)

Use this when your app needs an API token for the user's Gmail, Calendar, Slack and so on, without holding the provider's
client secret itself. The org admin enters their own provider credentials once (Sign-in & Connections); the broker
does the code exchange and hands the tokens to your app **once**. The broker never stores them.

Every call carries your **organization slug** (`org`). Without it the platform's own broker answers, not yours.
The return address must be **exactly a redirect URI registered on one of your enabled clients** (https, or `http://localhost` / `127.0.0.1` for development; no query string).

| Call | Purpose |
|---|---|
| `GET /connect/v1/providers?org=SLUG` | `[{ id, name, kind: "relay"\|"device", ready, clientId? }]`, only providers your org configured |
| `GET /connect/v1/start/{provider}?org=SLUG&challenge=…&return=…&state=…` | Redirects the browser to the provider's consent page |
| *(provider → provider's callback `/connect/callback/{group}` → your `return` URL)* | Comes back with `?handoff=…&state=…`, or `?error=access_denied\|failed&state=…` |
| `POST /connect/v1/claim` `{ handoff, verifier }` | Returns the tokens, **once**, valid 120 s |
| `POST /connect/v1/refresh` `{ provider, refreshToken, org }` | New access token (`400 invalid_grant` = the user must reconnect; `502` = provider down, retry later) |
| `POST /connect/v1/revoke` `{ provider, token, org }` | Best-effort revoke at the provider, always `204` |

```js
const B = 'https://console.chougale.com/connect/v1';
const ORG = 'your-org-slug';
const RETURN = 'https://maya.example.com/auth/callback';   // must equal a registered redirect URI

// 1. Start: keep {verifier, state} in the session, then redirect the browser to `url`.
export function startConnect(provider /* an id from GET /providers, e.g. 'slack' */) {
  const verifier = b64url(crypto.randomBytes(32));
  const challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
  const state = b64url(crypto.randomBytes(16));
  const q = new URLSearchParams({ org: ORG, challenge, return: RETURN, state });
  return { url: `${B}/start/${provider}?${q}`, verifier, state };
}

// 2. In the return route (check `state` first): claim immediately, the handoff lives 120 s.
export async function claim(handoff, verifier) {
  const r = await fetch(`${B}/claim`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ handoff, verifier }) });
  if (!r.ok) throw new Error('claim failed');       // 400 invalid_handoff: expired, reused, or wrong verifier
  return r.json();   // { accessToken, refreshToken?, expiresIn?, scopes[], account? }  (store them yourself, encrypted)
}

// 3. Later, when the access token expired.
export async function refreshConnection(provider, refreshToken) {
  const r = await fetch(`${B}/refresh`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ provider, refreshToken, org: ORG }) });
  return r.ok ? r.json() : null;                    // { accessToken, refreshToken?, expiresIn? }
}
```

Notes:
- `kind: "device"` providers (GitHub) use the provider's device flow directly with the returned `clientId`; there is no secret to broker.
- The org admin registers `https://console.chougale.com/connect/callback/<group>` as the redirect URI in each provider's own developer console (shown next to each provider on the Sign-in & Connections page).
- Rate limits per IP: start 20/min, claim 20/min, refresh 60/min, providers 60/min.
- If `providers` returns `[]`, the org has no broker entitlement yet or has not entered credentials. Unknown or switched-off orgs look the same on purpose.
- Do not log tokens, handoff ids or verifiers.

## 4. Optional: device key (DPoP, RFC 9449)

Binds the tokens to a key pair that only your app/device holds, so a stolen token is useless without the private key.
This is per client: the org admin can set **Require DPoP** on the client (then tokens without a proof are refused), or your
app can opt in by sending a proof anyway.

- Algorithms: `ES256`, `RS256`, `PS256`. The public key travels inside each proof; the private key never leaves the device.
- Store the private key properly: in the OS keychain or a `0600` file for a Node app/CLI; a non-extractable WebCrypto key in the browser. **Never ship one shared key in the package.**
- A proof is a short-lived signed JWT for one request: method (`htm`), exact URL (`htu`, with no query), time (`iat`), unique id (`jti`), and for API calls the hash of the access token (`ath`).

```js
const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });   // create once, then persist
const jwk = publicKey.export({ format: 'jwk' });                                               // public part only

export function dpopProof(method, url, accessToken /* only for API calls */) {
  const header = { typ: 'dpop+jwt', alg: 'ES256', jwk };
  const payload = { jti: crypto.randomUUID(), htm: method, htu: url, iat: Math.floor(Date.now() / 1000) };
  if (accessToken) payload.ath = b64url(crypto.createHash('sha256').update(accessToken).digest());
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
  const sig = crypto.sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return `${input}.${b64url(sig)}`;
}

// Token request: same as 2.2 plus the proof header. The response has token_type "DPoP".
await fetch(`${ISSUER}/token`, { method: 'POST', body, headers: { DPoP: dpopProof('POST', `${ISSUER}/token`) } });

// API call: scheme DPoP, and a proof that includes the token hash. Use the SAME key for refresh.
await fetch(`${ISSUER}/userinfo`, { headers: {
  Authorization: `DPoP ${accessToken}`, DPoP: dpopProof('GET', `${ISSUER}/userinfo`, accessToken) } });
```

Current scope: tokens are bound to the key and checked on every call. There is **no device list or approval screen yet**
(an org admin cannot see, approve or revoke individual devices). That would be built on top of this when you need it.

## 5. Security checklist

- Public client (browser/mobile/CLI): PKCE only, never embed a client secret. Confidential client: keep the secret on the server only.
- Always check `state` on the callback; generate a fresh `verifier` per login.
- Keep `redirect_uri` exact and registered; use https in production.
- Store refresh tokens encrypted, replace them on every refresh, and revoke them on logout.
- Validate tokens with `/userinfo`; do not trust a token's contents locally.
- Never log tokens, codes, verifiers, handoff ids or secrets.
