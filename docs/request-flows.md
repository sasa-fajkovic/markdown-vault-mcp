# Requests through the vault

Follow a hosted connector from its first unauthenticated request to an edit appearing in Obsidian. These sequences use the Compose defaults, Cloudflare Tunnel for the public gateway and Tailscale Serve for private access. If you use another public HTTPS proxy, substitute it for the Cloudflare edge and tunnel process in the first diagram.

## Discovery and registration

Only the gateway's public HTTPS origin goes through this tunnel. The connection that carries requests into the server is opened outbound by `cloudflared`. The example runs it on the Docker host. A tunnel process on the Compose network can forward directly to `http://gateway:8080`.

```mermaid
sequenceDiagram
    autonumber
    participant C as Hosted connector
    participant E as Cloudflare edge
    participant T as cloudflared on host
    participant G as MCP gateway
    T->>E: Establish outbound encrypted tunnel
    C->>E: HTTPS POST /mcp without a token
    E->>T: Forward request inside tunnel
    T->>G: HTTP via 127.0.0.1:18080 to port 8080
    G-->>T: 401 with WWW-Authenticate Bearer challenge
    T-->>E: Return challenge through tunnel
    E-->>C: 401 with resource_metadata URL
    C->>G: GET /.well-known/oauth-protected-resource/mcp
    G-->>C: Resource URL and authorization server
    C->>G: GET /.well-known/oauth-authorization-server
    G-->>C: Authorization, token and registration URLs
    opt First registration for this connector
        C->>G: POST /register with connector callback URI
        G-->>C: Client ID and registration details
    end
```

In local authorization mode the gateway advertises RFC 9207 issuer identification. It returns the same issuer on approval, cancellation and authorization errors redirected to the client. This lets a new ChatGPT connector register its stable callback URL. A clean installation has fresh client registrations. If ChatGPT reuses an old client ID, recreate its registration and approve the new connection.

Every later arrow to the **public gateway** in this guide travels through the same HTTPS edge, tunnel and local HTTP listener. Responses return the same way. The edge decrypts each request before forwarding it. It sees a password typed on the public sign-in form, bearer and refresh tokens, and note content. [What your HTTPS edge can see](oauth-storage.md#what-your-https-edge-can-see) The registered callback belongs to ChatGPT or Claude. Registering a client gives it an identifier. It still needs the owner's authorization and a token before it can use a tool.

## Approve a connector with the gateway password

This example uses the private approval option. The hosted connector stays on the public internet. The **owner's browser** opens the advertised authorization URL over Tailscale and carries the one-time code back to the connector. The password stays on the owner sign-in route.

```mermaid
sequenceDiagram
    autonumber
    participant C as Hosted connector
    actor B as Owner browser
    participant G as Public gateway
    participant S as Tailscale Serve
    participant O as Gateway owner socket
    C->>B: Open authorization URL
    B->>S: GET /notes-owner/authorize with PKCE challenge and state
    S->>O: Forward over owner.sock with Tailscale login
    O-->>B: Via Serve, redirect to private sign-in
    B->>S: HTTPS GET private sign-in URL
    S->>O: Forward over owner.sock<br/>with Tailscale login
    O-->>B: Via Serve, return form and browser cookie
    B->>S: POST owner, password, approval<br/>and CSRF token to sign-in URL
    S->>O: Forward form with<br/>Tailscale identity
    O-->>B: Via Serve, 303 to connector callback<br/>with code and state
    B->>C: GET registered callback with code and state
    C->>G: POST /token with code, callback and PKCE verifier
    G-->>C: Access token and refresh token
```

The public gateway and the owner socket belong to the **same gateway process**. With the default public password setup, the browser sends the form's GET and POST to `/local-login?request=…` on the public gateway instead. With private approval, Tailscale Serve delivers those requests to `/state/owner.sock`; the gateway verifies the expected Tailscale login and the gateway owner password. The connector sends `resource` for this gateway's full `/mcp` URL and exchanges the code using `grant_type=authorization_code`. [Owner setup and access rules](../README.md#restrict-approvals-to-tailscale)

## Approve through an external identity provider

In OIDC mode there are two OAuth exchanges. The **provider code** is for the gateway's registered web client. The **connector code** is for the hosted connector's registered callback. Provider endpoint URLs come from its configuration.

```mermaid
sequenceDiagram
    autonumber
    participant C as Hosted connector
    actor B as Owner browser
    participant G as Public gateway
    participant I as OIDC provider
    C->>B: Open gateway authorization URL
    B->>G: GET /authorize with callback, state<br/>and PKCE challenge
    G-->>B: Redirect to gateway consent
    B->>G: GET /consent, then POST consent decision
    G-->>B: Redirect to provider authorization endpoint
    B->>I: Authorize gateway client and sign in
    I-->>B: Redirect to gateway callback<br/>with provider code
    B->>G: GET /auth/callback<br/>with provider code and state
    G->>I: POST provider code and client credentials<br/>to provider token endpoint
    I-->>G: Provider tokens including signed ID token
    G-->>B: Redirect to hosted connector with connector code
    B->>C: GET connector callback with connector code and state
    C->>G: POST /token with connector code<br/>and PKCE verifier
    G-->>C: Tokens for the gateway
```

The gateway verifies the signed identity and checks the configured owner subject on MCP access. The provider receives the sign-in request. Subsequent note reads go to the gateway. [OIDC settings and callbacks](oauth-storage.md#external-identity-provider)

## Read a note, then edit its current revision

After MCP initialization, both operations are JSON-RPC `tools/call` requests sent by HTTP `POST /mcp` with `Authorization: Bearer <access-token>`. The example uses an agent allowed to read and edit `Projects/Garden/Plan.md`. Its first call is `read_file` with the vault-relative path. Its second is `edit_file` with that same path, the returned `revision`, and the full replacement `content`.

```mermaid
sequenceDiagram
    autonumber
    participant C as Hosted connector
    participant G as Public gateway
    participant O as Conflict observer
    participant D as CouchDB
    participant V as Vault files
    C->>G: POST /mcp · tools/call read_file(path)
    G->>G: Check token, owner<br/>and read policy
    G->>O: GET /status?path=…<br/>over Unix socket
    O->>D: GET /vault/{obfuscated-id}?conflicts=true
    D-->>O: Document revision<br/>and competing revisions
    O-->>G: Sync status
    G->>V: Read local snapshot
    G-->>C: Note content, local revision and sync status
    C->>G: POST /mcp · tools/call<br/>edit_file(path, revision, content)
    G->>G: Check edit policy and acquire write lock
    G->>O: Repeat status check under lock
    O->>D: Look up the current remote branches
    O-->>G: No known conflict
    alt Content differs
        G->>V: Stage edit, verify revision, archive old bytes,<br/>recheck revision and replace file
        G-->>C: Path and new local revision
    else Content unchanged
        G->>V: Verify revision
        G-->>C: Path and the same revision,<br/>nothing written or archived
    end
```

The observer socket is `/run/brain-conflicts/status.sock`. The observer authenticates to CouchDB using the provisioned mirror login. The **local revision** belongs in `edit_file`; CouchDB's `_rev` describes remote replication state. A stale local revision requires a fresh read. An unavailable observer can leave a read marked `unknown`; an unknown status or an existing conflict blocks the edit. A successful edit response with a new revision confirms the server file was replaced. Content identical to the file writes and archives nothing and returns the same revision. Delivery to a device happens separately. [Read and edit tools](../README.md#tools)

## Replicate the edit to a phone or laptop

The mirror and the gateway mount the same vault folder. The device opens its own private HTTPS connection when LiveSync runs. The following arrows group replication requests into a pull or push; the number of requests depends on outstanding changes and chunks.

```mermaid
sequenceDiagram
    autonumber
    participant V as Server vault files
    participant M as LiveSync mirror
    participant D as CouchDB
    participant S as Tailscale Serve
    participant P as Obsidian on device
    M->>V: Read changed local file
    M->>D: Replicate encrypted revision<br/>using mirror login
    D-->>M: Record revision
    P->>S: HTTPS sync to port 8444<br/>with device login
    S->>D: Forward via 127.0.0.1:15984<br/>to CouchDB port 5984
    D-->>S: Return outstanding revisions<br/>and requested chunks
    S-->>P: Deliver over the device connection
    P->>P: Decrypt and apply to local vault
    opt Next edit originates on this device
        P->>S: Push encrypted changes when connected
        S->>D: Forward replication requests
        M->>D: Pull changed revisions
        D-->>M: Return encrypted changes
        M->>V: Decrypt and write local file
    end
```

The mirror uses the internal `http://couchdb:5984/vault` database. The phone uses its paired device profile and the private HTTPS route. An offline phone catches up after it reconnects and Obsidian runs. An agent can read a device edit once the mirror has written it to the server vault.

## Renew or revoke a local connection

Token renewal uses the public route. Revoking the grant uses the owner dashboard. Here the dashboard is behind Tailscale; its management routes use the same Serve-to-socket path as private sign-in.

```mermaid
sequenceDiagram
    autonumber
    participant C as Hosted connector
    participant G as Public gateway
    actor B as Owner browser
    participant O as Private dashboard
    C->>G: POST /token with grant_type=refresh_token<br/>and current refresh token
    G-->>C: New access token and single-use refresh token
    B->>O: GET /notes-owner/ and sign in
    B->>O: POST /notes-owner/connections/manage<br/>to review one grant
    O-->>B: Show confirmation for the selected grant
    B->>O: POST confirmation to the same route
    O->>O: Revoke grant in gateway state
    C->>G: POST /mcp with access token from revoked grant
    G-->>C: 401 Unauthorized
    C->>G: POST /token with its refresh token
    G-->>C: OAuth error invalid_grant
```

A local access token lasts one hour. Successful renewal starts a fresh 30-day window for the new refresh token. A renewal with a valid refresh token, and with the client's secret if it registered one, draws on its client's own `/token` budget, so a flood of requests that lack either does not delay it. [Public endpoint limits](oauth-storage.md#public-endpoint-limits-and-storage) To resume after revocation the connector needs fresh owner approval. [Token lifetime and revocation](oauth-storage.md#token-lifetime-and-revocation)
