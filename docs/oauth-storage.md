# OAuth ingress and storage

Restrict sign-in for this gateway’s OIDC client to the account whose verified `sub` matches `OIDC_SUBJECT`. Configure the account restriction at your identity provider before exposing the gateway. For the Nextcloud OIDC Identity Provider app, assign this client to a dedicated Nextcloud group containing only that account. The gateway separately checks the verified subject on MCP requests. [Nextcloud OIDC client configuration](https://github.com/H2CK/oidc/wiki/User-Documentation)

The gateway enforces independent, process-wide request budgets on the public OAuth routes. The budgets use a monotonic clock and apply to all callers without relying on proxy headers.

| Route | Burst | Refill |
| --- | ---: | ---: |
| `POST /register` | 12 | 1 request per 5 minutes |
| `GET`, `HEAD`, `POST /authorize` | 30 | 1 request per 5 seconds |
| `GET`, `HEAD`, `POST /consent` | 30 | 1 request per 5 seconds |
| `POST /token` | 60 | 1 request per second |

On these routes the gateway accepts query strings up to 8 KiB and bodies up to 16 KiB. A body must finish within 10 seconds. The gateway responds with HTTP 429 and `Retry-After` when a budget runs out. The `/token` budget covers authorization-code exchanges and refreshes. A connector may need to wait for `Retry-After` even when it already has a grant. The budgets reset on restart and apply separately to each worker. Discovery, the IdP callback and MCP use their normal routes.

The gateway responds with HTTP 503 and `Retry-After: 60` on registration, authorization and consent when OAuth storage falls below its reserve or the filesystem usage check fails. `OAUTH_MIN_FREE_BYTES` defaults to `134217728` (128 MiB) and `OAUTH_MIN_FREE_INODES` to `1024`. Set either to `0` to disable that threshold. Setting both to `0` skips the filesystem usage check. The inode reserve applies on filesystems that report an inode total. If the OAuth home has yet to be created, the gateway checks its nearest existing parent. Existing sessions can still access MCP. The callback and token endpoint remain available under the storage reserve, subject to the token budget and available disk space. Writes can fail if storage fills completely. Check available space and inodes on the filesystem backing the gateway state, recover space, and retry sign-in.

FastMCP sets a 15-minute lifetime on unfinished authorization transactions. New dynamic client registrations expire after 30 days without a successful token exchange or refresh. Active connectors renew their registrations as they get tokens. A connector that returns after a longer gap may need to reconnect. The first OAuth flow after restart can start a background cleanup of expired records, and traffic can trigger further cleanup at most once per hour.

Registrations created before the lifetime was configured can have no expiry. A successful token exchange or refresh adds the 30-day lifetime. Before removing an obsolete registration without an expiry, take a cold backup of the gateway state and verify that its client ID is retired. If you cannot verify the client ID, keep the record. For a hard capacity limit, put gateway state on a dedicated filesystem or quota-managed volume and monitor space use. The filesystem reserve checks space at request admission, and request budgets apply per process.
