# OAuth ingress and storage

See the [network request diagrams](request-flows.md) to trace discovery, browser redirects and token exchange across the public tunnel and private owner route.

## Gateway password

The default setup needs one owner account on the gateway. Set `MCP_AUTH_MODE=local` and `VAULT_OWNER` in `.env`. After starting Compose, run `docker compose exec gateway python local_auth.py set-password owner`, replacing `owner` with that username. Enter the password at the prompt. It is used in the browser’s sign-in form. MCP tool calls use OAuth bearer tokens. Putting HTTP Basic authentication in front of the whole gateway would also challenge the connector’s discovery and token requests.

Add the public URL ending in `/mcp` to ChatGPT or Claude. Leave the connector’s client ID and secret blank for dynamic registration. Publish the entire gateway origin through your tunnel or HTTPS proxy so the connector can also reach discovery, registration, authorization and token endpoints. In the default single-origin setup, the diagram follows one connection from approval to its first note read.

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

The public gateway in this diagram is reached through your HTTPS proxy. The owner page is part of the same gateway. By default it uses the public origin. With [private approvals](../README.md#restrict-approvals-to-tailscale), discovery directs the browser to the separate Tailscale Serve listener for both authorization and sign-in. Only the owner’s allowed devices can reach it. The gateway checks the Tailscale login and owner password. Token exchange, refresh and tool calls still use the public origin. To review grants later, bookmark the owner dashboard root. Each new authorization uses its own request-specific sign-in URL.

### Before you approve

Approve only a request you started yourself just now. Besides the kind of agent, the approval page shows the name the client gave when it registered, in quotes, and when it registered, in UTC and as an age. Anyone who registers a client chooses its name, so the page labels it self-reported and the gateway does not verify it. A request started from someone else's ChatGPT or Claude account shows the same name and a fresh registration time, so these lines cannot prove a request is yours. Choose **Cancel** if you did not start the request, if it names a different agent, or if the name or registration time is not what you expect. The page cannot show which ChatGPT or Claude account started the request. **Connections** shows the same name and registration time for each connection.

### Token lifetime and revocation

| Locally issued credential | Valid for | What happens next |
| --- | --- | --- |
| Pending sign-in request | 10 minutes or 5 failed password attempts | Restart Connect if the request expires or ends. |
| Authorization code | 2 minutes | The connector exchanges the code and its PKCE verifier for tokens. |
| Access token | 1 hour | The connector sends it on MCP calls. An earlier access token can remain valid after refresh until it expires or its grant is revoked. |
| Refresh token | 30 days from issue | One successful exchange returns a new access token and a new single-use refresh token with a fresh 30-day window. An active connection can last longer than 30 days. |

If you suspect a leak, revoke the connection from **Connections**. The gateway rejects its access and refresh tokens on the next use. Replay of a spent refresh token by the same client within its original validity window also revokes that grant. Ordinary refresh alone cannot detect a copied access token. Each authorization has its own grant, so revoking one leaves other connections usable. [Dashboard and CLI instructions](../README.md#manage-connections)

The gateway stores owner password verifiers, client registrations and grants in `/state/auth/local-oauth.sqlite`. Each client registration is a JSON record. Unless the connector registered as a public client with `token_endpoint_auth_method` set to `none`, the record includes the client secret the gateway issued, in plain text. Dynamic registration issues a secret by default. The gateway stores only hashes of authorization codes, access tokens and refresh tokens. It also stores the random key that signs known-device cookies. Treat the state backup as a credential. In OIDC mode FastMCP keeps its registrations encrypted under `/state/auth/oauth-proxy` and issues no client secrets.

When the gateway starts, it upgrades the database schema in place and records the version in SQLite's `user_version`. A database created before versioning is adopted without data loss, and a gateway from before versioning still runs on the upgraded database. A versioned gateway refuses to start on a database newer than it supports. To roll back past such a change, restore the cold backup you took before upgrading.

### Failed sign-ins

Each Connect request allows 5 password attempts. After the fifth failure the gateway ends the request, and you start again from ChatGPT or Claude. The **Connections** sign-in page works the same way: after 5 failures on one page, choose **Start again** to load a fresh form. A sign-in page opened before a gateway restart expires, so reload it. These caps end one page. They do not limit guessing, because anyone can open a new page.

Repeated failures slow down further attempts. The first 3 failures on a count cost nothing, or the first 10 on the shared count used with the header. After that, the gateway waits after each failure before it checks another password on that count: 1 second, then 2, 4 and so on, up to 60 seconds. During the wait it answers HTTP 429 with `Retry-After` and does not check the password. 15 minutes without a failure resets a count. Counts live in memory and reset when the gateway restarts.

Which count applies depends on the browser:

| Browser | Count | Effect of a stranger's failures |
| --- | --- | --- |
| Signed in on this gateway before | Its own, cleared by a successful sign-in | None |
| Any other, without `OAUTH_CLIENT_IP_HEADER` | One count shared by every such browser and never cleared by a successful sign-in | A stranger who keeps failing keeps every new browser waiting, yours included, for as long as they continue |
| Any other, with the header set | One count per client address, cleared by a successful sign-in, and one shared count whose first 10 failures cost nothing and which a sign-in never clears | Within about 8 minutes of failures, even from one address, the shared count keeps every new browser waiting for as long as the stranger continues |

All strangers together get about 1,450 password checks per day in either mode. Each wait is at most 60 seconds, but a stranger who retries the moment a wait ends takes every check, so a new browser may not get one at all. [Private approvals](../README.md#restrict-approvals-to-tailscale) are the stronger option because strangers cannot reach the sign-in page. The header does not protect a new browser: one address can also use up the sign-in route budgets described under [public endpoint limits](#public-endpoint-limits-and-storage). The gateway delays attempts instead of locking the account, so strangers cannot slow the password check for a browser that has signed in before. Either way, use a long random password.

After each successful sign-in, on a Connect approval or on **Connections**, the gateway sets a known-device cookie for one year. It is named `__Host-notes-device` with path `/`, or `__Secure-notes-device` scoped to the owner path with private approvals. It is HttpOnly, Secure and SameSite=Lax, and each sign-in replaces it with a new one. It holds a random ID and a signature made with a key in the auth database. It grants no access. It only gives that browser its own failure count and its own budget on `/local-login` and `/connections/login`. The gateway ignores a cookie with a bad signature. It tracks up to 4096 devices and forgets the least recently used, which restarts that device's count. Browsers send it when ChatGPT or Claude opens the Connect page and when you submit the form, so a flood delays neither for a browser that has signed in before. Another site can make a browser send it only by opening a sign-in page, which at most uses up that browser's own budget. Each Connect page also sets a cookie for 10 minutes, so a browser that opens many of them may drop the known-device cookie under its per-site cookie limit; this is untested. A copied cookie gives its holder a second count, worth about 1,450 more password checks per day, but no access. `local_auth.py set-password` for any owner sets a new password, revokes that owner's connections and replaces the key, so every browser is unknown until it signs in again. Run it if you lose a signed-in device.

### What your HTTPS edge can see

Your tunnel or HTTPS proxy terminates TLS, so it sees each request in plain text. With the default public sign-in, that includes the owner password typed on the sign-in form and on **Connections**. On every setup it includes bearer tokens, refresh tokens and the note content that tools read and write. Use an edge operator you trust with all three. To keep the password off the edge, use [private approvals](../README.md#restrict-approvals-to-tailscale), which send sign-in and **Connections** through Tailscale. To stop floods before they reach the gateway, add rate-limiting rules at the edge for the routes listed under [public endpoint limits](#public-endpoint-limits-and-storage).

### Security log

The gateway writes one line per security event to standard error under the logger name `notes.auth`. Read the lines with `docker compose logs gateway`. Each line names the event and then lists fields with JSON-encoded values. Lines never contain passwords, tokens, authorization codes or cookies.

```text
2026-11-29 16:14:19,813 WARNING notes.auth event=sign_in_failed route="/connections/login" owner="owner" address="203.0.113.7" known_device=false attempt=1 limit=5
```

| Event | Level | Logged when | Fields |
| --- | --- | --- | --- |
| `sign_in` | INFO | A password is accepted | `route`, `owner`, `address`, `known_device` |
| `sign_in_failed` | WARNING | A password is rejected | `route`, `owner`, `address`, `known_device`, `attempt`, `limit` |
| `sign_in_throttled` | WARNING | An attempt arrives during the wait | `route`, `address`, `known_device`, `retry_after` |
| `grant_created` | INFO | You approve a connection | `owner`, `agent`, `grant`, `address` |
| `grant_revoked` | INFO, or WARNING for `replay` | A grant is removed | `owner`, `grant`, `reason` |
| `oauth_rate_limited` | WARNING | A request budget runs out, at most once per route per minute | `route`, `address`, `rejected`, `retry_after` |
| `mcp_token_rejected` | INFO | `/mcp` answers 401 to a request that carried a bearer token, such as an expired, revoked or forged one, at most once per minute | `address`, `rejected` |
| `legacy_cleanup_unavailable` | WARNING | In migration mode, at startup, if FastMCP lacks the expected cleanup method | none |

`owner` is `null` on a failed sign-in when the name typed is not a configured owner. `address` is `null` unless `OAUTH_CLIENT_IP_HEADER` is set and the request carried a valid address. `known_device` is `true` when the browser sent a valid known-device cookie. `grant` is the ID that **Connections** shortens and `local_auth.py grants` prints. `reason` is `dashboard`, `client_request` for a connector's revocation request, `replay` for reuse of a spent refresh token, `cli` or `password_reset`. `rejected` counts the requests refused on that route since its previous line, including the one that triggered this line. A route gets a line only when a request is refused at least a minute after its previous line, so the last refusals of a burst are counted in the next line for that route, if one comes. Counts reset when the gateway restarts. A connector's first request to `/mcp` carries no token and gets a 401 by design, so those requests are not logged. FastMCP's own line for each refused token, `Auth error returned`, is turned off so that a flood of bad tokens cannot push older lines out of the log. It also reported requests refused for a missing scope with HTTP 403, which the gateway does not log. Revocations made with `local_auth.py revoke` or `set-password` are logged to the terminal running `docker compose exec`, not to the container log. In OIDC mode your identity provider logs sign-ins, and the gateway logs only `oauth_rate_limited` and `mcp_token_rejected`.

### Audit log

The gateway writes one line for every tool call an agent makes, under the logger name `notes.audit`, in the same format as the security log. Reads, refused calls, calls waiting for approval and calls that fail with an unexpected error each get one line too. A malformed request, without a tool name or with arguments that are not an object, is refused before any tool runs and gets no line. Read the lines with `docker compose logs gateway | grep notes.audit`. The timestamp is the container's local time, which is UTC unless you set `TZ`.

```text
2026-11-29 22:08:33,373 INFO notes.audit event=tool_call tool="edit_file" operation="edit" agent="claude" grant="39d682fcbeb1f258bd62d696513ec874" client="55834d92-fe99-4e32-850e-118989d615f9" path="Projects/Plan.md" revision="v2-7ec03d3487605d50aae9ec71a2339c3a9f2d4a29c2578d613bdc0e9c6bc876c0" content_chars=7 decision="allow" outcome="ok" result_revision="v2-98a8ba283f09be5bfaad4ec0d07167b4663e1525a8d51b1ccc5bebce64e0664e" elapsed_ms=1
2026-11-29 22:08:33,507 INFO notes.audit event=tool_call tool="delete_file" operation="delete" agent="claude" grant="39d682fcbeb1f258bd62d696513ec874" client="55834d92-fe99-4e32-850e-118989d615f9" path="Projects/Plan.md" revision="v2-98a8ba283f09be5bfaad4ec0d07167b4663e1525a8d51b1ccc5bebce64e0664e" decision="deny" outcome="denied" error="PermissionError" code="denied" elapsed_ms=18
```

A line leaves out the fields for arguments the call did not send. Every value is JSON-encoded, so a path with a quote or a line break stays inside one line. Each string is cut to 512 characters as written in the line, where an escaped character such as an emoji takes up to 12, and each list to 16 items or 1,024 characters. `truncated` names the fields that were cut, and a line stays under 11 KB. A value of an unexpected type, such as an object sent as a path, is logged as its type name only.

| Field | Sent by the agent | Meaning |
| --- | --- | --- |
| `tool` | Yes | The tool name requested, including names that do not exist |
| `operation` | No | The policy operation: `list`, `search`, `read`, `create`, `edit`, `move`, `delete` or `restore`. `null` when the call ended before the policy check, for example on invalid arguments |
| `agent` | No | `claude` or `chatgpt`, from the connection's callback |
| `grant` | No | The connection's grant ID, as **Connections** shortens it and `local_auth.py grants` prints it. `null` in OIDC mode |
| `client` | No | The OAuth client ID the gateway assigned when the connector registered. It is not a credential |
| `path`, `destination`, `folder`, `entry_id`, `section_id` | Yes | The arguments as sent. For `restore_file`, `path` is the original path of the archived file |
| `restore_id` | Yes for `restore_file` | The restore ID sent, or the one `delete_file` returned |
| `revision`, `revisions` | Yes | The revisions the agent supplied |
| `query_chars`, `content_chars` | Length only | The length in characters of the search text or the content sent |
| `decision` | No | `allow`, `deny`, `no_rule`, `ask_pending`, `ask_approved` or `ask_declined`. `null` when no rule was checked |
| `request` | No | The approval request ID, for `ask_` decisions |
| `outcome` | No | `ok`, `denied`, `approval_required`, `invalid_argument`, `not_found`, `conflict`, `stale_revision`, `unavailable` when the sync observer or CouchDB cannot answer, `refused` for any other rejected request, `cancelled`, or `error` for an unexpected failure |
| `error` | No | The error class, such as `PermissionError`, `FileChanged` or `binascii.Error` for content that is not valid base64 |
| `code` | No | The code at the start of the error text the agent received, listed under [Tool errors](../README.md#tool-errors). Omitted when the call succeeded or was cancelled |
| `result_revision`, `status`, `sync_status` | No | The file revision and status the tool returned |
| `remote_revision` | No | The sync server revision that `merge_conflict`, `delete_file` or `sync_status` returned |
| `elapsed_ms` | No | Time spent on the call |

`outcome` groups the codes. `denied` covers `access_denied`, `denied`, `no_rule`, `approval_declined` and `hidden`. `not_found` covers `not_found` and `unknown_tool`. `conflict` covers `already_exists`, `sync_conflict` and `sync_changed`. `unavailable` covers `sync_unavailable` and `sync_needs_owner`. `error` is `internal_error`. `approval_required`, `invalid_argument` and `stale_revision` match the code of the same name, and `refused` covers every other code.

The audit log never contains note content, file bytes, section text, search text or results, page cursors, folder instructions, error messages, OAuth tokens, authorization codes, client secrets, cookies or passwords. It does contain note paths, folder names and revisions, which can reveal what you write about. A log entry's file name comes from its first line: `create_log_entry` does not log it, but a later call that names the file does. Protect the container logs, and any copy you ship or back up, as you protect the vault.

If the gateway cannot build or write a line, it writes `event=tool_call_unrecorded` at ERROR with `tool` and `error`, straight to standard error if the audit logger itself fails, and the call's result is unchanged. FastMCP logs an unexpected failure at ERROR with a traceback ending in the error message, just before the audit line, and the agent receives that message after `[internal_error]`. A call refused with any other code gets no FastMCP line at the default log level, and invalid arguments get a WARNING with the tool name, the number of errors and their types. Treat the audit line as the record of the call and the traceback as debugging output.

The gateway keeps no copy of its own. Docker's log configuration sets retention: the Compose file keeps at most two files of 5 MB for each service, and removing or recreating the container discards them, as `docker compose up -d --build` does after an upgrade. Configure a logging driver if you need a longer history.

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

The gateway gives each public OAuth route its own request budget. The budgets use a monotonic clock, reset on restart and apply separately to each worker.

| Route | Burst | Refill |
| --- | ---: | ---: |
| `POST /register` | 12 | 1 request per 5 minutes |
| `GET`, `HEAD`, `POST /authorize` | 30 | 1 request per 5 seconds |
| `GET`, `HEAD`, `POST /consent` | 30 | 1 request per 5 seconds |
| `GET`, `POST /local-login` | 16 | 1 request per 5 seconds |
| `POST /connections/login` | 8 | 1 request per 10 seconds |
| `POST /connections/manage` | 40 | 1 request per 2 seconds |
| `POST /revoke` | 30 | 1 request per 2 seconds |
| `POST /token` | 60 | 1 request per second |

On these routes the gateway accepts query strings up to 8 KiB and bodies up to 16 KiB. A body must finish within 10 seconds. The gateway responds with HTTP 429 and `Retry-After` when a budget runs out. Discovery, the IdP callback and MCP use their normal routes.

By default every caller of a route shares its budget. Strangers then share `/register` and `/authorize` with you, and the sign-in routes with every browser that lacks a known-device cookie, so a flood of any of them makes you wait. A browser with a known-device cookie has its own budget on `/local-login` and `/connections/login` in every mode, including on the Connect page that ChatGPT or Claude opens. Set `OAUTH_CLIENT_IP_HEADER` to the header in which your proxy passes the client address, for example `CF-Connecting-IP` behind Cloudflare, and each address gets the burst and refill in the table. A route-wide ceiling then caps all addresses together. On most routes it is four times the burst, refilling four times as fast, so four addresses can use it up. On `/local-login` and `/connections/login` it equals the table's numbers, so one address can use it up. A handful of addresses can drain any route's ceiling. The gateway groups IPv6 addresses by their /64 prefix. Requests whose header is missing, repeated, longer than 45 characters, not an IP address or an IPv6 address with a zone such as `%eth0` share one budget. The gateway tracks up to 4096 address budgets and forgets the least recently used one beyond that, which gives that address a fresh budget. Set the header only if your proxy replaces any value the client sends and the gateway is reachable only through that proxy. A client that can set the header itself can claim a new address on every request, and only the route-wide ceiling then limits it. Leave it empty if you are unsure.

`POST /token` is split by credential rather than by address. A request draws on a budget for its client ID, with the burst and refill in the table, when it carries an unexpired authorization code or refresh token issued to that client and passes that client's authentication. A client registered with a secret must send it in the form or with HTTP Basic, checked as the token endpoint checks it. Everything else, such as unknown clients, malformed requests, made-up codes, forged tokens and copied tokens without the secret, draws on the shared or per-address budget. A request without a token issued to that client, or without that client's secret, therefore cannot make the client wait. In local mode a code or refresh token that was already spent still counts, so a replay that passes client authentication reaches the replay check and revokes the grant even during a flood. A confidential client's copied token sent without the secret is rejected before that check and leaves the grant in place. Whether ChatGPT and Claude register with a secret was not determined. In OIDC mode the gateway looks the code up in FastMCP's code store and checks a refresh token by its signature only. A copied OIDC refresh token therefore keeps drawing on its client's budget until it expires, even after it was spent. The gateway tracks up to 4096 client budgets.

The gateway reads a token request's body, up to 16 KiB within 10 seconds, before choosing the budget. It then makes one indexed SQLite read in local mode, or up to two reads of FastMCP's encrypted store in OIDC mode, skipped for codes longer than 128 characters. A request whose token matches is then authenticated as its client, which reads the client registration. Requests pay this cost even when their budget is empty. Measured in-process on one development machine, a rejected request cost the gateway about 0.05 ms in local mode and up to about 0.75 ms in OIDC mode, and authenticating a matching request added about 0.06 ms in local mode. Stop larger floods at the edge.

The gateway responds with HTTP 503 and `Retry-After: 60` on every route in the table except `/token`, `/connections/login` and `/connections/manage` when OAuth storage falls below its reserve or the filesystem usage check fails. `OAUTH_MIN_FREE_BYTES` defaults to `134217728` (128 MiB) and `OAUTH_MIN_FREE_INODES` to `1024`. Set either to `0` to disable that threshold. Setting both to `0` skips the filesystem usage check. The inode reserve applies on filesystems that report an inode total. If the OAuth home has yet to be created, the gateway checks its nearest existing parent. Existing sessions can still access MCP. The callback and token endpoint remain available under the storage reserve, subject to the token budget and available disk space. Writes can fail if storage fills completely. Check available space and inodes on the filesystem backing the gateway state, recover space, and retry sign-in.

In external OIDC mode, FastMCP sets a 15-minute lifetime on unfinished authorization transactions. New dynamic client registrations expire after 30 days without a successful token exchange or refresh. Active connectors renew their registrations as they get tokens. A connector that returns after a longer gap may need to reconnect. The first OAuth flow after restart can start a background cleanup of expired records, and traffic can trigger further cleanup at most once per hour.

Registrations created before the lifetime was configured can have no expiry. A successful token exchange or refresh adds the 30-day lifetime. Before removing an obsolete registration without an expiry, take a cold backup of the gateway state and verify that its client ID is retired. If you cannot verify the client ID, keep the record. For a hard capacity limit, put gateway state on a dedicated filesystem or quota-managed volume and monitor space use. The filesystem reserve checks space at request admission, and request budgets apply per process.
