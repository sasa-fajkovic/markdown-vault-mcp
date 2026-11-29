# OAuth ingress and storage

See the [network request diagrams](request-flows.md) to trace discovery, browser redirects and token exchange across the public tunnel and private owner route.

## Gateway password

The default setup needs one owner account on the gateway. Set `MCP_AUTH_MODE=local` and `VAULT_OWNER` in `.env`. After starting Compose, run `docker compose exec gateway python local_auth.py set-password owner`, replacing `owner` with that username. Enter the password at the prompt. It is used in the browser’s sign-in form. MCP tool calls use OAuth bearer tokens. Putting HTTP Basic authentication in front of the whole gateway would also challenge the connector’s discovery and token requests.

Add the public URL ending in `/mcp` to ChatGPT or Claude. Leave the connector’s client ID and secret blank for dynamic registration. Publish the entire gateway origin through your tunnel or HTTPS proxy so the connector can also reach discovery, registration, authorization and token endpoints. The diagram follows one connection from approval to its first note read.

```mermaid
sequenceDiagram
    participant C as Hosted connector
    actor B as Owner in browser
    participant G as Public gateway
    participant P as Owner sign-in page
    C->>G: Discover endpoints and register client
    C->>B: Open authorization link
    B->>G: GET /authorize with PKCE challenge
    G-->>B: Redirect to owner sign-in page
    B->>P: Enter owner password and choose Connect
    P-->>B: Redirect to connector callback with code
    B->>C: Deliver authorization code
    C->>G: POST /token with code and PKCE verifier
    G-->>C: Access token and refresh token
    C->>G: Call /mcp with access token
    G-->>C: Return permitted tool result
```

The public gateway in this diagram is reached through your HTTPS proxy. The owner page is part of the same gateway. By default it uses the public origin. With [private approvals](../README.md#restrict-approvals-to-tailscale), the redirect takes the browser to a separate Tailscale Serve listener. Only the owner’s allowed devices can reach it. The gateway checks the Tailscale login and owner password. Token exchange, refresh and tool calls still use the public origin. To review grants later, bookmark the owner dashboard root. Each new authorization uses its own request-specific sign-in URL.

### Token lifetime and revocation

| Locally issued credential | Valid for | What happens next |
| --- | --- | --- |
| Pending sign-in request | 10 minutes | Restart Connect if the request expires. |
| Authorization code | 2 minutes | The connector exchanges the code and its PKCE verifier for tokens. |
| Access token | 1 hour | The connector sends it on MCP calls. An earlier access token can remain valid after refresh until it expires or its grant is revoked. |
| Refresh token | 30 days from issue | One successful exchange returns a new access token and a new single-use refresh token with a fresh 30-day window. An active connection can last longer than 30 days. |

If you suspect a leak, revoke the connection from **Connections**. The gateway rejects its access and refresh tokens on the next use. Replay of a spent refresh token by the same client within its original validity window also revokes that grant. Ordinary refresh alone cannot detect a copied access token. Each authorization has its own grant, so revoking one leaves other connections usable. [Dashboard and CLI instructions](../README.md#manage-connections)

The gateway stores owner password verifiers, client registrations and grants in `/state/auth/local-oauth.sqlite`. The gateway stores only hashes of authorization codes, access tokens and refresh tokens. Treat the state backup as a credential.

## External identity provider

Use OpenID Connect (OIDC) when you want your existing identity provider to authenticate the owner. The gateway acts as an OAuth client of that provider and as the OAuth server for the hosted connector. The two registrations have different callbacks and credentials.

1. Register a confidential web client at your provider. Allow the authorization code flow, the `openid offline_access` scopes and RS256-signed ID tokens. Register **`https://notes.example.org/auth/callback`**, substituting your public gateway origin. Restrict the provider registration to the intended owner.
2. Set these values in the gateway’s private `.env`. Replace the example origins and placeholders. Set `OIDC_SUBJECT` to the owner’s verified `sub` for this client. Copy the client ID and secret from the provider registration.

   ```dotenv
   MCP_PUBLIC_URL=https://notes.example.org
   MCP_AUTH_MODE=oidc
   OIDC_PROVIDER=discovery
   OIDC_ISSUER=https://id.example.org
   OIDC_ID=your-provider-client-id
   OIDC_SECRET=your-provider-client-secret
   OIDC_SUBJECT=your-owner-subject
   ```

3. Leave `MCP_OWNER_URL`, `MCP_OWNER_TAILSCALE_LOGIN` and `MCP_OWNER_SUBJECT` empty. Skip the local `set-password` step. Start Compose, or recreate the existing gateway with `docker compose up -d --build --no-deps gateway`. Standard discovery reads `OIDC_ISSUER/.well-known/openid-configuration`. The gateway must reach the provider’s discovery, keys and token endpoints, and your browser must reach its sign-in page. For the Nextcloud OIDC app use `OIDC_PROVIDER=nextcloud` and set `OIDC_ISSUER` to the Nextcloud base URL.
4. In ChatGPT or Claude, add `https://notes.example.org/mcp` with the optional client credentials blank. Sign in at your provider. Use the gateway’s policy CLI to allow the connector to read, then verify a note read in the connector. [Agent permissions](../README.md#agent-permissions)

```mermaid
sequenceDiagram
    participant C as Hosted connector
    actor B as Owner in browser
    participant G as Public gateway
    participant I as Identity provider
    C->>B: Open gateway authorization link
    B->>G: Start authorization and review consent
    G-->>B: Redirect browser to provider
    B->>I: Sign in
    I-->>B: Redirect with provider code
    B->>G: Deliver provider code to /auth/callback
    G->>I: Exchange provider code and verify identity
    G-->>B: Redirect with connector code
    B->>C: Deliver connector code
    C->>G: Exchange code for gateway tokens
    C->>G: Call /mcp with gateway access token
```

The gateway checks the verified owner subject on MCP access. The built-in **Connections** dashboard manages locally issued grants and is unavailable in OIDC mode. Use the provider’s controls for its upstream authorization. The local token lifetimes and immediate dashboard revocation described above apply only to local grants.

## Migrate from OIDC to local sign-in

`MCP_AUTH_MODE=migration` sends fresh authorizations to the local gateway while accepting existing OIDC-backed sessions. The dashboard lists local grants during migration. Keep the private owner settings empty until you have switched fully to local mode. Older deployments with `OIDC_ID` set and no explicit mode select OIDC.

To migrate, take a cold backup, set `VAULT_OWNER` to the existing `OIDC_SUBJECT` to preserve the owner’s grants and tool permissions, then set `MCP_AUTH_MODE=migration`. Recreate the gateway and run `docker compose exec gateway python local_auth.py set-password OWNER` for the original owner. Reconnect each hosted account individually and verify an authenticated note read. Use `grants` to confirm each new authorization. Existing attempts already at the external sign-in page should start again. Once every intended account has a verified local grant, set `MCP_AUTH_MODE=local` and recreate just the gateway. It now rejects every legacy token. Retire the old OIDC client at the identity provider before re-enabling legacy validation in any future rollback.

In external or migration mode, restrict sign-in for the gateway’s OIDC client to the account whose verified `sub` matches `OIDC_SUBJECT`. Configure the account restriction at your identity provider before exposing the gateway. For the Nextcloud OIDC Identity Provider app, assign this client to a dedicated Nextcloud group containing only that account. The gateway separately checks the verified subject on MCP requests. [Nextcloud OIDC client configuration](https://github.com/H2CK/oidc/wiki/User-Documentation)

## Public endpoint limits and storage

The gateway enforces independent, process-wide request budgets on the public OAuth routes. The budgets use a monotonic clock and apply to all callers without relying on proxy headers.

| Route | Burst | Refill |
| --- | ---: | ---: |
| `POST /register` | 12 | 1 request per 5 minutes |
| `GET`, `HEAD`, `POST /authorize` | 30 | 1 request per 5 seconds |
| `GET`, `HEAD`, `POST /consent` | 30 | 1 request per 5 seconds |
| `GET`, `POST /local-login` | 16 | 1 request per 5 seconds |
| `POST /revoke` | 30 | 1 request per 2 seconds |
| `POST /token` | 60 | 1 request per second |

On these routes the gateway accepts query strings up to 8 KiB and bodies up to 16 KiB. A body must finish within 10 seconds. The gateway responds with HTTP 429 and `Retry-After` when a budget runs out. The `/token` budget covers authorization-code exchanges and refreshes. A connector may need to wait for `Retry-After` even when it already has a grant. The budgets reset on restart and apply separately to each worker. Discovery, the IdP callback and MCP use their normal routes.

The gateway responds with HTTP 503 and `Retry-After: 60` on registration, authorization and consent when OAuth storage falls below its reserve or the filesystem usage check fails. `OAUTH_MIN_FREE_BYTES` defaults to `134217728` (128 MiB) and `OAUTH_MIN_FREE_INODES` to `1024`. Set either to `0` to disable that threshold. Setting both to `0` skips the filesystem usage check. The inode reserve applies on filesystems that report an inode total. If the OAuth home has yet to be created, the gateway checks its nearest existing parent. Existing sessions can still access MCP. The callback and token endpoint remain available under the storage reserve, subject to the token budget and available disk space. Writes can fail if storage fills completely. Check available space and inodes on the filesystem backing the gateway state, recover space, and retry sign-in.

In external OIDC mode, FastMCP sets a 15-minute lifetime on unfinished authorization transactions. New dynamic client registrations expire after 30 days without a successful token exchange or refresh. Active connectors renew their registrations as they get tokens. A connector that returns after a longer gap may need to reconnect. The first OAuth flow after restart can start a background cleanup of expired records, and traffic can trigger further cleanup at most once per hour.

Registrations created before the lifetime was configured can have no expiry. A successful token exchange or refresh adds the 30-day lifetime. Before removing an obsolete registration without an expiry, take a cold backup of the gateway state and verify that its client ID is retired. If you cannot verify the client ID, keep the record. For a hard capacity limit, put gateway state on a dedicated filesystem or quota-managed volume and monitor space use. The filesystem reserve checks space at request admission, and request budgets apply per process.
