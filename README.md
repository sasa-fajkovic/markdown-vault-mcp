# Markdown Vault MCP

Keep your 2nd brain in a self-hosted folder of Markdown notes and attachments. Open the same files in Obsidian or another editor and give ChatGPT or Claude access through MCP. Each deployment serves one owner. You choose which operations each agent can perform.

## Folder rules and descriptions

`AGENTS.md` files cascade. When an agent reads a Markdown note or asks for a folder's rules, the gateway returns every `AGENTS.md` from the vault root down to that folder, root first. If two rules conflict, the closer one wins.

`README.md` files do not cascade. A folder's `README.md` describes only that folder, and the agent reads it when it starts work there. A parent folder's README reaches the agent only if the agent reads that file itself. [Folder instructions and descriptions](#folder-instructions-and-descriptions)

`IGNORE.md` files hide paths from every agent. Each line is a gitignore-style pattern for its folder and everything below it, and a `!` line shows a path again. Agents cannot list, search, read or change hidden paths, and a call that names one returns `[hidden]`. [Hidden files (IGNORE.md)](#hidden-files-ignoremd)

## How it works

```mermaid
flowchart TB
    Device["Obsidian on phone or laptop"] <-->|"Private HTTPS · LiveSync"| DB
    Agent["ChatGPT or Claude"] <-->|"HTTPS · OAuth token"| Edge["Cloudflare Tunnel or another HTTPS proxy"]
    subgraph Host["Your server"]
        DB[("CouchDB")] <--> Mirror["LiveSync mirror"]
        Mirror <--> Vault["Vault folder on disk"]
        Gate["MCP gateway"] <-->|"Read and write files"| Vault
        Gate <-->|"Unix socket"| Observer["Conflict observer"]
        Observer <--> DB
        Vault -.-> History["Optional Git history"]
    end
    Edge <--> Gate
```

**When you edit a note**, the LiveSync plugin sends the change over your private sync route (for example, Tailscale) to CouchDB. The server mirror syncs the same database to ordinary Markdown files and attachments. Edits made through the gateway travel back along that path when your devices sync.

**When an agent reads a note**, its server calls the public `/mcp` endpoint. The gateway checks the token, owner and tool permissions, reads the requested content from the vault, and sends the result back through the HTTPS proxy. The provider receives the content its agent reads. Your devices can be offline. LiveSync encrypts note content and obfuscates paths in CouchDB. The mirror and gateway have access to plaintext files on your server.

Follow the [request-by-request network diagrams](docs/request-flows.md) for connector sign-in, note reads and edits, device sync, token renewal and revocation.

## Choose how to sign in

| Setup | Where you approve a connector | Where you manage connections |
| --- | --- | --- |
| [Gateway password (default)](docs/oauth-storage.md#gateway-password) | Enter the owner username and password on the gateway’s public HTTPS page. | Open the public gateway homepage and sign in to **Connections**. |
| [Gateway password on Tailscale](#restrict-approvals-to-tailscale) | Open the private sign-in page on an allowed device. Tailscale verifies your identity and the gateway checks your password. | Open **Connections** at the private owner URL. Hosted agents still call the public gateway. |
| [External identity provider (OIDC)](docs/oauth-storage.md#external-identity-provider) | Your browser signs in at your provider. The gateway accepts the configured owner identity. | The built-in **Connections** dashboard is unavailable in OIDC mode. Manage the upstream authorization at your provider. |

All three use OAuth bearer tokens for MCP requests. The gateway password is entered in a browser form. For an internet-facing install, use [Tailscale approvals](#restrict-approvals-to-tailscale), because the default mode serves the owner password form on the public origin. See the [authorization guide](docs/oauth-storage.md) for connection diagrams, token lifetimes and revocation. For routing and recovery, see [Rehearse a deployment](docs/deployment.md).

With the gateway password, approve only a request you started yourself just now; the client name and registration time on the approval page cannot prove that a request is yours. [Before you approve](docs/oauth-storage.md#before-you-approve)

With the gateway password, each sign-in page accepts 5 password attempts. After 3 failures the gateway waits before it checks another password, 1 second at first and doubling up to 60 seconds. During the wait it answers HTTP 429 with `Retry-After` and the number of seconds to wait. A successful sign-in leaves a signed known-device cookie in that browser for one year. That browser then has its own failure count and sign-in budget, so a stranger's guessing does not slow it down. Other browsers share a count, so a stranger's failures can make you wait on a new browser. In every mode the registration, authorization, consent, sign-in, connection management, token and revocation routes have request budgets and answer HTTP 429 when one runs out, and a connector renewing its tokens draws on its own `/token` budget. [Failed sign-ins](docs/oauth-storage.md#failed-sign-ins)

If your HTTPS proxy passes the client address in a header, for example `CF-Connecting-IP` behind Cloudflare, you can set `OAUTH_CLIENT_IP_HEADER` in `.env` to that header name. Each address then gets its own request budgets and failure count, under a route-wide ceiling and a shared count whose first 10 failures are free, and the [security log](docs/oauth-storage.md#security-log) records it. Set it only if the proxy replaces any value the client sends and the gateway is reachable only through that proxy, because a client that can set the header itself can claim a new address on every request. Leave it empty if you are unsure. [Public endpoint limits](docs/oauth-storage.md#public-endpoint-limits-and-storage)

## Start a fresh vault

These steps use the default gateway password. For an existing identity provider, follow the [OIDC configuration](docs/oauth-storage.md#external-identity-provider) when setting up authentication. You need Docker with Compose and an HTTPS route to the gateway (reverse proxy or tunnel). The gateway authenticates the owner, issues connector tokens and serves MCP in one container. Use a filesystem that supports Linux file operations, including exclusive rename and hard links. On Unraid, set `VAULT_DIR` to the share's pool or disk path, such as `/mnt/cache/notes/vault`, instead of `/mnt/user/notes/vault`, because the FUSE user share layer (`fuse.shfs`) does not support exclusive rename, and keep that share on a single pool or disk; see [Vault storage on Unraid](docs/deployment.md#vault-storage-on-unraid). Start in this repository with a new vault directory.

1. Copy the environment template and restrict access.

   ```sh
   umask 077
   cp .env.example .env
   mkdir -p local/pairing
   ```

   On Linux, create the default vault directory with `sudo install -d -m 0700 -o 16842 -g 16842 local/vault`. Both the mirror and the gateway write as that UID. On Docker Desktop for Mac, create it with `mkdir -p local/vault` in a directory shared with Docker.

2. Edit `.env`. Use fresh values for your installation.

   | Variable | Value |
   | --- | --- |
   | `MCP_PUBLIC_URL` | Public HTTPS origin of the gateway, for example `https://notes.example.org`. |
   | `MCP_AUTH_MODE`, `VAULT_OWNER` | Leave the mode as `local`. Set the owner name you will enter on the connector sign-in page. |
   | `DEVICE_URL` | Private HTTPS origin your devices will use to reach CouchDB, including the port. Use the address printed by Tailscale Serve. |
   | `COUCHDB_USER`, `COUCHDB_PASSWORD` | Database administrator login. Generate a new password locally, for example with `openssl rand -hex 32`. |
   | `VAULT_DIR`, `PAIRING_DIR` | Local directories for vault files and private pairing materials. Defaults live under the ignored `local/` directory. |

   The other settings are optional. [Settings](#settings) lists each one with its default.

3. Make the CouchDB listener available to your devices. On the Tailscale host that runs Docker, an example is `tailscale serve --bg --https=8444 http://127.0.0.1:15984`. Check the URL with `tailscale serve status` and restrict access to the intended devices in your tailnet policy. Configure your public reverse proxy to forward the entire gateway origin to `http://127.0.0.1:18080` on the Docker host. OAuth discovery, registration and callback routes all use that origin. Keep the CouchDB origin private. [Tailscale Serve documentation](https://tailscale.com/docs/reference/tailscale-cli/serve)

4. Provision and start the services.

   ```sh
   docker compose --profile setup run --rm provision
   docker compose up -d --build
   docker compose exec gateway python local_auth.py set-password owner
   docker compose ps
   docker compose logs --tail 25 mirror
   ```

   For gateway password sign-in, replace `owner` in the password command with your configured `VAULT_OWNER` and enter a unique password at the prompt. For external OIDC, omit the password command.

   Provisioning creates one database, separate mirror and device logins, encrypted sync settings, and the device profile. Rerunning the command checks the existing membership and profile. Wait for the mirror to report `LiveSync active`. Run one gateway and one mirror per vault.

5. Pair each device. Create a fresh local vault in Obsidian, enable the **Self-hosted LiveSync** community plugin, and import the Setup URI from `local/pairing/device.uri`. Enter the wrapping passphrase from `device.passphrase` and choose **Join this device**. On a rootful Linux Docker host, both files are owned by root with mode 0600, so read them with `sudo`, for example `sudo cat local/pairing/device.uri`. Under **Sync Settings → Sync Mode**, select **LiveSync**. On mobile, keep Obsidian open for the initial sync. Create a small note and confirm that it appears in the server vault folder. Anyone with both pairing files can use the device login. Transfer them privately. [LiveSync setup URI instructions](https://github.com/vrtmrz/obsidian-livesync/blob/1.0.52/docs/settings.md#connect-with-setup-uri)

6. Add `https://notes.example.org/mcp` (using your real hostname) as a custom connector in ChatGPT or Claude. Follow the browser prompt to sign in with your gateway password or at your configured identity provider. Leave the connector client ID and secret blank for dynamic registration. Both clients use OAuth dynamic registration. Before the test, [grant list, read, and edit for that client](#agent-permissions). If edits require approval, approve the request and have the client retry. To verify the complete path, ask the agent to read your test note, edit one section, and confirm the change in Obsidian.

## Settings

Set these in `.env` and run `docker compose up -d` after a change. The gateway checks all of its settings when it starts. If any value is invalid, it does not start, and `docker compose logs gateway` lists the problems, one line each, naming the variable to change. An invalid `MCP_AUTH_MODE` comes first, and the settings that depend on the mode are checked once it is valid. `MCP_OWNER_SUBJECT` is compared with the owner, and `MCP_OWNER_URL` with `MCP_PUBLIC_URL`, once those are valid.

| Variable | Default | Effect |
| --- | --- | --- |
| `MCP_PUBLIC_URL` | Required | Public HTTPS origin of the gateway, such as `https://notes.example.org`. |
| `MCP_AUTH_MODE` | `oidc` if `OIDC_ID` is set, otherwise `local` | `local`, `oidc` or `migration`. [Authentication modes](docs/oauth-storage.md) |
| `VAULT_OWNER` | Empty | Owner name for the gateway password. Required in `local` mode unless `OIDC_SUBJECT` is set, and must equal `OIDC_SUBJECT` when both are set in `local` or `migration` mode. |
| `OIDC_SUBJECT` | Empty | The owner's verified `sub` at the identity provider. Required in `oidc` and `migration` mode. |
| `OIDC_PROVIDER` | `discovery` | `discovery` or `nextcloud`. Used in `oidc` and `migration` mode. |
| `OIDC_ISSUER`, `OIDC_ID`, `OIDC_SECRET` | Empty | HTTPS issuer URL, client ID and client secret at the identity provider. Required in `oidc` and `migration` mode. [External identity provider](docs/oauth-storage.md#external-identity-provider) |
| `MCP_OWNER_URL`, `MCP_OWNER_TAILSCALE_LOGIN`, `MCP_OWNER_SUBJECT` | Empty | Private approvals over Tailscale. Set all three or none, in `local` mode only. [Restrict approvals to Tailscale](#restrict-approvals-to-tailscale) |
| `MCP_HERMES_READ_FOLDER` | Empty | Vault-relative folder to expose read-only via local OAuth. [Connect Hermes](#connect-hermes-to-a-shared-folder) |
| `MCP_EXTRA_INSTRUCTIONS` | Empty | Up to 2000 characters of plain text on one line, added to the agent instructions. [Tools](#tools) |
| `MCP_REJECTED_FOLDER_NAMES` | Empty | Comma-separated folder names where agents may not create or move files. [Tools](#tools) |
| `MCP_EDIT_RETENTION_DAYS` | `30` | Whole number of days to keep each edit archive. `0` keeps them forever. [History, backup and recovery](#history-backup-and-recovery) |
| `MCP_EDIT_ARCHIVE_MAX_GB` | `10` | Whole number of gigabytes all edit archives may use. `0` removes the cap. [History, backup and recovery](#history-backup-and-recovery) |
| `MCP_READ_MAX_CHARS` | `100000` | Whole number of characters of text one read or page returns, at least `1000`. `0` removes the limit. [Pages and the read limit](#pages-and-the-read-limit) |
| `OAUTH_CLIENT_IP_HEADER` | Empty | Header in which your HTTPS proxy passes the client address, such as `CF-Connecting-IP`. [Choose how to sign in](#choose-how-to-sign-in) |
| `OAUTH_MIN_FREE_BYTES`, `OAUTH_MIN_FREE_INODES` | `134217728`, `1024` | Free space the OAuth routes keep in reserve. `0` turns a threshold off. [Public endpoint limits](docs/oauth-storage.md#public-endpoint-limits-and-storage) |
| `DEVICE_URL` | Required | Private HTTPS origin, with port, that devices use to reach CouchDB. Read by provisioning. |
| `COUCHDB_USER`, `COUCHDB_PASSWORD` | Required | CouchDB administrator login. |
| `VAULT_DIR` | `./local/vault` | Host directory of the vault files, owned by UID 16842. |
| `PAIRING_DIR` | `./local/pairing` | Host directory for the device pairing files. |
| `MCP_BIND_PORT`, `SYNC_BIND_PORT` | `18080`, `15984` | Loopback ports on the Docker host for the gateway and CouchDB. [Rehearse a deployment](docs/deployment.md) |

### Connect Hermes to a shared folder

In local authentication mode, create a visible vault folder for notes and attachments to share. Set `MCP_HERMES_READ_FOLDER` to its vault-relative path, for example `Shared/Agent`, and recreate the gateway. Each directory in the path must be a real directory. Set the desired `list`, `search` and `read` [operation rules](#agent-permissions) for client `hermes`.

In Hermes, configure the MCP server with the gateway URL, `auth: oauth`, `oauth.redirect_host: 127.0.0.1`, `oauth.redirect_port: 8768` and `oauth.scope: openid offline_access`. The gateway accepts the exact callback `http://127.0.0.1:8768/callback`. Run `hermes mcp login SERVER_NAME` and approve the connection in your browser. The browser must be able to reach the Hermes loopback listener. A remote installation can temporarily forward the browser's loopback port to the Hermes host over SSH.

The grant permits `list_files`, `search`, `read_file`, `read_lines` and `get_folder_instructions` within the shared folder, subject to your rules. Paths start at the share root. Folder instructions above it and whole-vault sync information are private. `IGNORE.md` rules from the vault root down still hide paths inside the share. The owner can label the connection during consent. Hermes stores its own tokens. To withdraw a grant, revoke it under **Connections**. Clearing the setting and recreating the gateway disables access for all Hermes grants. Revoke existing grants before assigning a different folder if those clients should lose access.

## Manage connections

For a locally issued grant, open the private owner URL if configured, or the public gateway homepage in the default single-origin configuration. Sign in with your gateway owner account. **Connections** lists each active authorization, its approval time, and its last authenticated MCP request (UTC). Give each connection a label when signing in or edit it later to distinguish workspaces. Existing grants show “No request recorded yet” until their next request. Owner sessions last 30 minutes.

Choose **Revoke…** beside a connection and confirm to invalidate its access and refresh tokens. Other connections keep working. **Revoke all connections…** asks for a separate confirmation and affects every active connection for the signed-in owner. To restore access, reconnect the client and sign in again. The connector may still appear installed in that client after revocation.

Use `docker compose exec gateway python local_auth.py grants` to see each grant’s ID, owner, connector and creation time (Unix seconds). To disconnect a single authorization, run `docker compose exec gateway python local_auth.py revoke GRANT_ID`. Two sign-ins from the same client receive independent grants. At the connector, reconnect and sign in again for a new grant. Resetting an owner’s password with `set-password` invalidates all local grants for that owner.

Existing OIDC installations can transition one client at a time. [Authentication modes and cutover](docs/oauth-storage.md)

### Restrict approvals to Tailscale

In local authentication mode, you can require both an approved Tailscale device and the gateway owner password to authorize a connector or manage grants. Discovery gives connectors a browser authorization URL under `MCP_OWNER_URL`. Open it on an enrolled device connected to Tailscale. The public listener serves discovery, registration, token exchange, revocation and MCP calls. It returns 404 for `/authorize`. Existing grants survive this change.

1. On the Linux host running Docker and Tailscale, use `tailscale whois --json CLIENT_TAILSCALE_IP` to find the owner's exact `UserProfile.LoginName`. Set these three values together in `.env`. Use the value of `VAULT_OWNER` for `MCP_OWNER_SUBJECT`. Choose a private HTTPS hostname distinct from the public hostname.

   ```dotenv
   MCP_OWNER_URL=https://your-server.your-tailnet.ts.net:8445/notes-owner
   MCP_OWNER_SUBJECT=owner
   MCP_OWNER_TAILSCALE_LOGIN=you@example.org
   ```

2. In your tailnet policy, allow only your intended devices to reach the Docker host on TCP 8445. Check existing grants too, including any default allow-all rule. Use the private Tailscale Serve listener for the owner socket. Keep the public proxy pointing to the gateway's HTTP listener.

   ```sh
   docker compose up -d --build --no-deps gateway
   state_dir=$(docker inspect "$(docker compose ps -q gateway)" --format '{{range .Mounts}}{{if eq .Destination "/state"}}{{.Source}}{{end}}{{end}}')
   sudo tailscale serve --bg --https=8445 "unix:$state_dir/owner.sock"
   sudo tailscale serve status
   ```

3. Browser cookies share a hostname across ports. If CouchDB uses the same Tailscale hostname on 8444, reserve the owner path on that listener as well. Apply the same reservation on any other HTTPS port serving apps on that hostname, or dedicate a hostname to approvals.

   ```sh
   sudo tailscale serve --bg --https=8444 --set-path=/notes-owner text:Reserved
   ```

4. On an allowed device with Tailscale connected, open the configured owner URL with a trailing slash and sign in. The public homepage should return HTTP 404 and an anonymous MCP request should return HTTP 401. Connect a test client from that device, approve it on the private page, then revoke it in **Connections** and verify its next MCP call returns HTTP 401.

For a memorable dashboard address, you can configure a private HTTPS hostname to redirect its homepage to the full Tailscale owner URL, including the trailing slash. Keep `MCP_OWNER_URL` pointed at Tailscale Serve so new OAuth requests reach their request-specific approval page and the gateway receives the Tailscale identity. The shortcut is optional.

## Agent permissions

The gateway denies operations until you grant them. Policy is keyed by the verified owner and the registered callback for `chatgpt` or `claude`. Two ChatGPT workspaces connected as the same owner share the same gateway rules. An agent client can also have its own approval prompts.

```sh
for operation in list search read; do
  docker compose exec -T gateway python policy.py set chatgpt "$operation" allow
done
docker compose exec -T gateway python policy.py set chatgpt edit ask
docker compose exec -T gateway python policy.py pending
docker compose exec -T gateway python policy.py approve REQUEST_ID
```

Choose `allow`, `ask` or `deny` for each of `list`, `search`, `read`, `create`, `edit`, `move`, `delete` and `restore`. [Tools](#tools) lists the operation each tool needs. Substitute `claude` to configure Claude. The separate `instructions` rule defaults to `deny` and applies to MCP changes to `AGENTS.md`, including both ends of a move, restores to an instructions path and conflict merges. The gateway uses the stricter of the two rules and issues at most one approval request. To approve each of these changes yourself, run `docker compose exec -T gateway python policy.py set chatgpt instructions ask`. Obsidian and direct filesystem access retain their own permissions.

Run `docker compose exec -T gateway python policy.py clients` to list the agent clients that have used the gateway, one JSON line per owner and client. A client appears after its first call that is allowed or held for approval. Calls refused by a `deny` rule or because no rule is configured are not recorded.

Agents that can create or edit files can write any content into your notes, so a plugin on your devices that runs code from note content, such as Dataview JavaScript or Templater, would run what an agent wrote.

An approval applies to one identical retry within ten minutes. Use `decline REQUEST_ID` to decline. A decline also stays in force for an identical retry for the same ten minutes. You approve one specific change. The full arguments, including any note body, are bound to the approval by a fingerprint, so a retry with different content needs a new approval. `policy.py pending` does not show the note text. It shows the path and other arguments, with the size and SHA-256 of the UTF-8 text the agent sent as `content_bytes` and `content_sha256`. For a base64 write, shown as `"encoding": "base64"`, both describe the base64 text, not the decoded file bytes. Before you approve, read the proposed text in the agent conversation, or compare the SHA-256 of that exact text with `content_sha256`. Each further page of a list or long read is a separate call that needs its own approval. For such a call, `cursor` shows the position the page starts from, such as `{"after": "Projects/Garden/Plan.md"}` or a line, column and revision, instead of the opaque string the agent sent, which the fingerprint still binds. A `list_conflicts` cursor comes from the observer and is shown as the agent sent it. Expired rows are removed on authorized operations or policy administration. Keep gateway state and earlier backups private.

On first use after upgrade, the gateway removes old approval bodies, rebuilds the policy database to clear deleted approval data from SQLite pages, and retains live approval fingerprints. The rebuild needs free space on the policy volume. If interrupted, the next access retries it. Earlier backups may still contain note bodies.

## Tools

| Task | Tools |
| --- | --- |
| Navigate notes and local guidance | `list_files`, `search`, `get_folder_instructions` |
| Read and write | `read_file`, `read_lines`, `create_file`, `edit_file`, `move_file` |
| Work with one heading | `list_sections`, `read_section`, `replace_section` |
| Capture a retry-safe event | `create_log_entry` |
| Delete and recover | `delete_file`, `restore_file` |
| Inspect and resolve sync conflicts | `sync_status`, `list_conflicts`, `read_conflict_versions`, `merge_conflict` |

Each tool needs one [policy operation](#agent-permissions). A change to an `AGENTS.md` path also needs the `instructions` rule.

| Operation | Tools |
| --- | --- |
| `list` | `list_files`, `list_conflicts` |
| `search` | `search` |
| `read` | `read_file`, `read_lines`, `get_folder_instructions`, `list_sections`, `read_section`, `sync_status`, `read_conflict_versions` |
| `create` | `create_file`, `create_log_entry` |
| `edit` | `edit_file`, `replace_section`, `merge_conflict` |
| `move` | `move_file` |
| `delete` | `delete_file` |
| `restore` | `restore_file` |

Paths are relative to the vault. Place attachments with the material they support, for example `Projects/Garden/Design/planting-plan.svg`. Use base64 for binary files. If a file is not UTF-8 text, `read_file`, `read_lines` and the section tools return a `not_utf8` error that asks for base64. The per-file limit is 4 MiB. A path can be at most 4088 bytes in UTF-8. Agents cannot read, move or delete a file with a longer path, which is refused with `invalid_path`, and `list_files` and `search` leave it out. A file in the vault folder whose path is 4,089 to 4,095 bytes stops the LiveSync mirror from syncing any file until it is removed, so rename or remove such a file on the host. `list_files` and `search` also leave out file and folder names that are not valid UTF-8. The mirror cannot read such names, so they never sync. Each file or folder name can be at most 255 bytes on ext4, XFS and Btrfs.

For project-specific guidance, see [Folder instructions and descriptions](#folder-instructions-and-descriptions).

By default, agents can create and move files into folders of any name. To keep them out of generic folders, set `MCP_REJECTED_FOLDER_NAMES` in `.env` to a comma-separated list of folder names, for example `Attachments`. Creates, moves and log entries into a folder with one of those names, at any depth and in any letter case or Unicode form, are then rejected. The gateway does not start if an entry is a path, a hidden name or otherwise not a valid folder name.

LiveSync syncs files, not folders, so a folder stays on the server after its last file is moved or deleted. The gateway removes such folders: directly after `move_file` and after a `delete_file` that the mirror has applied, and within about two minutes after a move or deletion that a device synced, once the folder has been unchanged for a minute. It removes only empty folders, with a removal that fails when the folder holds anything, and never the vault root or a folder whose name starts with a dot. The check that a folder is unchanged and its removal are separate steps, so a folder that the mirror recreates empty at that instant can still be removed. A folder that holds only hidden entries stays, and the gateway logs one `notes.folders` line with `event=folder_prune_stopped` for it. `list_files` leaves out folders with no visible file anywhere below them.

The gateway gives agents built-in instructions about paths, links, folder rules and conflicts. To add your own conventions, set `MCP_EXTRA_INSTRUCTIONS` in `.env` to plain text on one line, up to 2,000 characters. The gateway appends it to the built-in instructions. Run `docker compose up -d gateway` after changing either value.

`edit_file` replaces a complete file. For one heading, list the sections and use `replace_section` with the returned section ID and revision. A stale revision requires a reread. The observer checks CouchDB for known competing revisions before a write. An edit on an offline device can still arrive later. A conflict blocks ordinary changes to that path. Read the competing versions before merging.

`list_conflicts` reads the CouchDB changes feed for every page and adds nothing to the synced database. Its time grows with every document in the vault database, counting notes, chunks and deleted documents, which CouchDB reports as `doc_count` plus `doc_del_count`. With CouchDB on one CPU and the observer on half a CPU, as in `compose.yaml`, one call took about 2 seconds per page at 100,000 documents, 4.1 seconds at 200,000 and 6.3 seconds at 300,000. Each conflict resolved earlier added 0.25 to 0.4 ms in different measurements. A page that takes longer than the observer's 7-second limit fails, as the first page did at 300,000 documents with 2,000 resolved conflicts. The error then says to retry later or check single paths with `sync_status`. Calls that arrive while a listing runs share its scan of the changes feed, so two or three calls at once at 200,000 documents each took about 4.2 seconds.

New names must stay distinct on every device. Creating, moving, restoring or logging to a file or folder name is refused when it differs from an existing one only by letter case or Unicode form. An empty variant folder does not block the name and is removed. A new name ending with a dot or space is refused because Windows drops it, but a deleted file can still be restored to its original path. A new name is also refused while the sync server still holds a live file under it or a letter-case variant. Retry once that change has synced. To change only the case of a name, move the file to a different name, wait until `sync_status` on the old path shows `remote_deleted` true or `remote_document` false, then move it to the final name. For a folder name, first move every file out of the folder. Renaming a folder this way can leave a visible conflict on a case-insensitive device that the gateway cannot merge. Resolve it on that device.

When two variant folders both hold files, neither accepts new files or log entries. A deleted file can still be restored to its original path in either folder, and a file from either folder can be moved to a new name in either one. A restore or move is refused when a variant folder already holds that name. Moving a file to the same name in the other folder is a case-only rename and is also refused. To merge the folders, move every file out of one of them to a distinct name, wait until `sync_status` reports the old paths deleted, then move the files to their final names.

For a long note, call `read_lines` to read the opening text or any numbered line range, including material before the first heading. A page holds at most `limit` lines and 12,000 characters, or `MCP_READ_MAX_CHARS` when that is lower. To continue, pass `next` as `cursor` without `start_line`, `start_column` or `revision`. For a Markdown note, a call without `cursor` also returns `folder_instructions`, as `read_file` does.

### Folder instructions and descriptions

When you ask an agent to start or resume work in a folder, the gateway directs it to read that folder's `README.md`. Its text describes the folder. The same read returns the applicable `AGENTS.md` files in `folder_instructions`, ordered from the vault root to the requested folder. Each file keeps its path. If two rules conflict, the agent should follow the closer one.

```text
vault/
|-- Projects/
|   |-- AGENTS.md
|   |-- Garden/
|   |   |-- README.md
|   |   `-- Design/
|   |       `-- AGENTS.md
|   `-- Kitchen/
|       `-- AGENTS.md
`-- Inbox/
```

| Start a session in | Folder description | Instructions the agent receives, in order |
| --- | --- | --- |
| `Projects/Garden` | `Projects/Garden/README.md` | `Projects/AGENTS.md` |
| `Projects/Garden/Design` | None | `Projects/AGENTS.md`, then `Projects/Garden/Design/AGENTS.md` |
| `Inbox` | None | None |

If the README exceeds the read limit, the agent reads it in pages with `read_lines`. If the read fails or the result omits `folder_instructions`, the agent calls `get_folder_instructions` with the folder path. This also works when the README is missing. When no ancestor or local file supplies rules, it returns `{"items": [], "next": null}` and the session continues. Both files are optional. A child can inherit its parent's rules without copying them or adding a reference. Changes take effect on the next lookup after sync.

### Hidden files (IGNORE.md)

An `IGNORE.md` file hides paths in its folder and every folder below it from all agents. It is an ordinary note, so it syncs and you edit it like any other. Its name is recognised in any letter case. Agents can never list, search, read or change an `IGNORE.md`.

Each line is a pattern, as in `.gitignore`:

- A pattern without `/` matches a file or folder name at any depth below the `IGNORE.md`.
- A pattern with a leading or inner `/` matches a path from the folder that holds the `IGNORE.md`.
- A trailing `/` matches folders only.
- `*` matches any run of characters within one name, and `?` matches one character.
- A line starting with `!` shows a matching path again, also inside a hidden folder.
- Blank lines and lines starting with `#` are skipped. Matching ignores letter case and Unicode form.

A pattern that matches a folder hides everything in it. The gateway applies every `IGNORE.md` from the vault root down to a path. Within one file the last matching line decides, and a deeper file overrides a higher one.

```text
vault/
|-- IGNORE.md
|-- Health/
|   |-- IGNORE.md
|   |-- Plan.md
|   `-- Labs.md
|-- Wealth/
|   |-- IGNORE.md
|   |-- Budget.md
|   |-- Salary.md
|   `-- Taxes/
|       `-- 2026.md
`-- Recipes/
    |-- IGNORE.md
    |-- apple.abc
    `-- banana.abc
```

| File | Lines | Effect |
| --- | --- | --- |
| `IGNORE.md` | `*.abc` | Hides every `.abc` file in the vault |
| `Health/IGNORE.md` | `*`, then `!Plan.md` | Hides the folder except `Plan.md` |
| `Wealth/IGNORE.md` | `Salary.md`, then `Taxes/` | Hides one file and one folder |
| `Recipes/IGNORE.md` | `!banana.abc` | Shows `banana.abc` despite the root rule |

Agents see `Health/Plan.md`, `Wealth/Budget.md` and `Recipes/banana.abc`. To keep a folder private, prefer `*` with `!` lines over listing each file: a file added or renamed later stays hidden. A shown file reveals the name of the folder that holds it. A hidden `AGENTS.md` no longer gives agents its rules, and a hidden `README.md` no longer describes its folder. With `*`, add `!AGENTS.md` to keep the folder's rules for the files you show.

`list_files`, `search` and `list_conflicts` leave hidden paths out. A call that names a hidden path, or a path inside a hidden folder, is refused with `[hidden]` whether or not the file exists, also when a folder in it differs only in letter case or Unicode form from the folder in the vault, and the server instructions tell the agent to tell you instead of looking for it another way. A folder argument is refused only when a pattern hides the folder itself and nothing below it is shown. A change to an `IGNORE.md` applies from the next call after it reaches the vault folder.

When the gateway cannot use an `IGNORE.md`, it hides everything in that folder and below until you fix the file. It logs one `notes.ignore` line with `event=ignore_file_unusable`, the file's path and a reason: `unsupported_line`, with the line number, for `**`, `[`, `]`, `\` or an empty name between slashes; `too_large` above 64 KiB; `not_utf8`; `unreadable` for a symbolic link, a folder or a file that cannot be read; or `several_files` when one folder holds the name in more than one letter case.

Hiding applies only to agents using the gateway. Obsidian, paired devices and direct filesystem access still see every file, hidden files still sync, and the gateway's [policy rules](#agent-permissions) still apply to the paths agents can see.

### Pages and the read limit

Lists and long reads come in pages. `list_files`, `search`, `list_sections`, `get_folder_instructions`, `list_conflicts` and `read_conflict_versions` return their entries as `items`, with `next` set to null on the last page. `read_lines` and base64 `read_file` return `next` beside their content. To continue, repeat the call with the same path, folder, query or `recursive` value and `cursor` set to `next`. A cursor is an opaque string that only the call which returned it accepts. Any other cursor returns `invalid_argument`. `list_conflicts` is the exception: its cursor comes from the observer, which encodes in it where the page ended, and the gateway passes it on unchanged. A cursor from another tool, an invalid one or one longer than 4,096 characters also returns `invalid_argument` there.

| Tool | A page holds at most | When the data changes between pages |
| --- | --- | --- |
| `list_files`, `search` | `limit` entries, 1 to 200 and 100 by default, and `MCP_READ_MAX_CHARS` characters | The next page starts after the last path returned. A path added after it appears, and paths added or removed before it do not shift later pages. A file renamed during paging to a path before the last one returned is missed, and a file already returned that is renamed to a path after it is returned again |
| `list_sections` | `limit` sections and `MCP_READ_MAX_CHARS` characters | `stale_revision`. List the sections again |
| `read_lines` | `limit` lines and 12,000 characters, or `MCP_READ_MAX_CHARS` when lower | `stale_revision`. Start a new read |
| `read_file` with base64 | `MCP_READ_MAX_CHARS` characters of base64 | `stale_revision`. Read again without `cursor` |
| `get_folder_instructions` | `MCP_READ_MAX_CHARS` characters | Instructions already returned changed: `stale_revision`. Call again without `cursor` |
| `read_conflict_versions` | `MCP_READ_MAX_CHARS` characters of version text. Every page lists all `revisions` | `sync_changed`. Read the versions again without `cursor` |
| `list_conflicts` | 50 conflicts. A page can be empty before the end | The next page continues where the previous one ended, in the observer's internal order |

`MCP_READ_MAX_CHARS` in `.env` limits how much text one read or page returns, 100,000 characters by default. It counts one character per Unicode code point, so an emoji counts as one:

- For text, it counts the text itself: a file, a section, a page of lines, or a page of base64 or of competing version text.
- For `list_files`, `search`, `list_sections` and `get_folder_instructions`, it counts each entry written as JSON, with its quotes, escapes, key names and separators. A Markdown `read_file` or `read_section`, and a `read_lines` call without `cursor` on a Markdown note, count each `folder_instructions` entry the same way, in one total with their text. That total can exceed the limit by one entry, because the entry that names or counts the rules closest to the vault root is always added. A page always holds at least one entry, so a single entry longer than the limit, such as a heading line of more than 100,000 characters, comes back alone. Such an entry is bounded only by the 4 MiB file limit, and its response can be far larger on the wire: in one measurement, `list_sections` on a 4 MiB note whose only heading is the control character U+0001 took 54,526,517 bytes of HTTP response.

The result's own fields, such as `path`, `revision`, `sync_status` and `next`, are not counted. The limit is not a size on the wire or in tokens. The HTTP response carries a result twice, as `structuredContent` and as JSON text, and JSON escapes quotes, backslashes and control characters, so heavily escaped content is several times larger than its character count. In one measurement, a `read_file` of 100,000 characters took 200,518 bytes of HTTP response for ASCII letters, 800,518 bytes for emoji and 1,300,518 bytes for the control character U+0001. How many tokens a model spends on a result depends on the model, the client and the text: roughly 25,000 for 100,000 characters of English prose by the common estimate of four characters per token, and more for scripts such as Chinese or Japanese and for escaped text.

Above the limit:

- `read_file` refuses text with `read_limit` and names `read_lines`. For Markdown it also names `list_sections` and `read_section`, and tells the agent to read the folder instructions with `get_folder_instructions` for that path before acting.
- `read_section` refuses a longer section with `read_limit`, names its line range for `read_lines`, and also tells the agent to read the folder instructions with `get_folder_instructions` first.
- `read_conflict_versions` refuses when one competing version is longer, since a merge needs each version whole. Ask the owner to resolve the conflict on a synced device or raise the limit.
- A Markdown `read_file` or `read_section`, and a `read_lines` call without `cursor` on a Markdown note, return `folder_instructions` within the same total as the text, plus at most that one entry. The closest folder's `AGENTS.md` takes precedence, so it is fitted first, then each folder up to the vault root, and the list keeps its order from the root down. An `AGENTS.md` that does not fit comes back with null `content` and an `error` that names `get_folder_instructions`. One longer than the limit on its own names `read_lines`. When the text leaves too little room for a pointer to each rule, the first rule whose pointer does not fit and every rule between it and the vault root are replaced by one entry for the `AGENTS.md` closest to the vault root. Its `error` says how many more after it were left out and names `get_folder_instructions`. The gateway never leaves a rule out without an entry that names or counts it, and the server instructions tell agents to read such entries before acting.

For a note longer than the limit, change one heading at a time with `replace_section`, which keeps the rest of the note as it is. The gateway has no tool that edits a range of lines. `edit_file` replaces the whole note with exactly the content it receives, and accepts any content whose revision matches. Content rebuilt from only some `read_lines` pages therefore deletes the rest of the note. Use `edit_file` on such a note only with its complete new text, after reading every page with the same revision. The 4 MiB per-file limit still applies. Set `0` for no read limit. The gateway does not start with a value that is not a whole number, or with one from 1 to 999. Run `docker compose up -d gateway` after changing it.

### Tool errors

A refused or failed call returns one text item with `isError` set. The text starts with a code in square brackets, then a sentence for the agent:

```text
[stale_revision] The file changed. Read the latest revision first.
[no_rule] The owner has not granted the delete operation to this agent. No rule is configured for this operation, so ask the owner to add one.
```

Scripts and clients can match on the code. The sentence can change between releases. The [audit log](docs/oauth-storage.md#audit-log) records the code but not the sentence.

| Code | Meaning |
| --- | --- |
| `access_denied` | The connection does not belong to the vault owner or names no agent client |
| `denied` | A `deny` rule covers the operation |
| `no_rule` | No rule is configured for the operation. The owner has to add one |
| `approval_required` | An `ask` rule holds the call. The sentence names the request ID. Retry the identical call after approval |
| `approval_declined` | The owner declined this exact call. A decline lasts ten minutes from the owner's decision |
| `invalid_argument` | An argument is missing, has the wrong type, is out of range or is malformed, such as an invalid `list_conflicts` cursor |
| `unknown_tool` | No tool has this name |
| `invalid_path` | The path is not a relative vault path with visible file and folder names, has a file or folder name longer than the vault's filesystem allows, 255 bytes on ext4, XFS and Btrfs, or is longer than 4088 bytes |
| `not_found` | Nothing exists at the path, a folder in the path is a file or a symbolic link, or no deleted file has the restore ID |
| `not_a_file` | The path is a folder, a symbolic link or another file that is not a regular file, such as a FIFO or a device |
| `already_exists` | A file or folder already exists at the target path |
| `rejected_folder` | The path uses a folder name from `MCP_REJECTED_FOLDER_NAMES` |
| `hidden` | An [`IGNORE.md`](#hidden-files-ignoremd) hides the path from agents, whether or not it exists |
| `name_collision` | The name differs from an existing one only by letter case or Unicode form |
| `case_only_rename` | A move changes only letter case or Unicode form |
| `unsyncable_name` | A new name ends with a dot or space |
| `not_utf8` | The file is not UTF-8 text. Read it as base64 |
| `invalid_base64` | Content sent as base64 does not decode |
| `too_large` | A file, merged note or conflict exceeds a size limit |
| `read_limit` | A whole-file text read, a section or a competing version is longer than `MCP_READ_MAX_CHARS`. Read a file or section in pages with `read_lines`. Ask the owner to resolve such a conflict on a synced device or raise the limit |
| `section_boundary` | A section replacement would change headings outside that section |
| `stale_revision` | The file changed after the revision the agent sent. Read it again |
| `entry_id_in_use` | The log entry ID is already used with different content |
| `delete_unconfirmed` | The deletion to restore never finished. Retry the original delete |
| `restore_unavailable` | The archived bytes for the restore are missing. Check vault history or a backup |
| `archive_full` | Archiving the old version for this edit would exceed `MCP_EDIT_ARCHIVE_MAX_GB` |
| `sync_conflict` | The path has an unresolved LiveSync conflict |
| `sync_changed` | The sync server's copy differs from what the call expected, for example because the branches changed. Read again |
| `sync_pending` | The sync server has not caught up with an earlier change. Retry shortly |
| `sync_refused` | The observer cannot handle this request, for example a note format it does not support |
| `sync_unavailable` | The observer or CouchDB cannot be reached or did not answer in time. Retry later |
| `sync_needs_owner` | The sync setup needs the owner's attention, such as rejected CouchDB credentials. Retrying will not help |
| `internal_error` | An unexpected failure. The gateway logs a traceback |

## History, backup and recovery

An agent deletion archives the exact bytes in the server vault’s hidden `.brain-mcp-trash` directory and returns a restore ID. The gateway checks those bytes against the synced copy and submits the deletion against that specific CouchDB revision. A `confirmed` receipt means CouchDB recorded the deletion and the mirror has removed the path. `remote_confirmed_check_mirror` means CouchDB recorded the deletion while the mirror still showed a file. Check its current contents before taking further action. Offline devices receive changes when they reconnect. After a lost reply, retry the same path and revision. If CouchDB has since stored a newer revision with the same bytes, for example because another device saved the file again, the retry deletes that revision instead. The retry is refused when the bytes differ, when that newer revision was saved after the earlier deletion reached CouchDB, or when CouchDB no longer stores the revision saved directly after the one the deletion was based on. That last case follows a device that changed the file and changed it back before syncing, or a database compaction. The retry then keeps failing with "The branches changed", and so does a delete at the reread revision while the mirror file is unchanged. To delete the file, change its content and delete the revision the edit returns. The restore ID from the interrupted delete then stays unconfirmed: `restore_file` keeps asking to retry the original delete, which can no longer succeed, and `purge-trash` keeps its archived copy. The edit archive keeps the earlier bytes. If the mirror rewrote the file meanwhile, the retry reports that the file changed; read it again and delete that revision. Receipts from older versions may return `legacy_unverified`. Call `restore_file` with that ID to recover the file at its original path when it is free and the naming rules above allow it. Obsidian and direct filesystem deletions have their own behavior.

To preview removal of trash payloads confirmed more than 90 days ago, run `docker compose exec -T gateway python policy.py purge-trash --older-than-days 90`. Add `--apply` to remove eligible payloads. The command keeps receipt metadata and skips legacy, unconfirmed and interrupted restores. Purged bytes require history or backup recovery. Trash stays intact until the operator runs a purge.

Whole-file edits and section replacements save the exact previous file in the hidden `.brain-mcp-edits` directory before overwriting it. An edit that leaves the bytes unchanged writes nothing, creates no archive and returns the current revision. New archives are Deflate-compressed. On the first agent edit that saves an archive after the gateway starts, then about hourly on such an edit, or sooner when the archives are near the cap, the gateway removes archives whose file modification time is more than `MCP_EDIT_RETENTION_DAYS` days old by the host clock, 30 by default. That includes old archives copied back into the directory with their original file times, so restore archives to a separate location. Set it to `0` to keep archives forever. The archived ZIP files of a vault may total at most `MCP_EDIT_ARCHIVE_MAX_GB` gigabytes of 1,000,000,000 bytes, 10 by default. Set it to `0` for no cap. When a new archive would exceed the cap, the gateway rejects the edit, removes no archives and names both settings and the `purge-edits` command below. Both settings take whole numbers in `.env`, and the gateway does not start with any other value. Run `docker compose up -d gateway` after changing either. Each ZIP contains `metadata.json` with the original path and revision, and `content` with the previous bytes. Inspect `metadata.json` and extract `content` to a separate location before reapplying changes. Conflict merges write directly to CouchDB. Read their competing revisions before merging. Native edits, conflict merges and archives already removed by retention or by an earlier version rely on sync history and backups.

To remove edit archives sooner than the retention setting would, preview removal of archives older than 14 days with `docker compose exec -T gateway python policy.py purge-edits --older-than-days 14`. Add `--apply` to remove eligible ZIPs. The cutoff must be at least seven days unless you add `--allow-recent`, which accepts any cutoff from zero days. When edit recovery storage is full, raise `MCP_EDIT_ARCHIVE_MAX_GB`, shorten `MCP_EDIT_RETENTION_DAYS`, or back up `.brain-mcp-edits`, preview a shorter cutoff with `--allow-recent`, then add `--apply`. Purged revisions require sync history or a backup for recovery.

For periodic history of visible notes and attachments, run the included script on a Linux host with Bash, Git, rsync, flock and GNU coreutils. Give it a dedicated private history directory outside the vault and an account with read access to the files.

```sh
./history/capture.sh /srv/notes/vault /srv/notes/history
git --git-dir=/srv/notes/history/vault.git log -- 'Projects/Garden/Plan.md'
git --git-dir=/srv/notes/history/vault.git show 'COMMIT:Projects/Garden/Plan.md' > recovered-plan.md
```

Each run commits visible changes to a local bare repository. A second run with identical files adds no commit. Hidden state and symlinks are excluded. Schedule it with your existing job runner at the recovery interval you need. The vault history contains private plaintext. The history directory also keeps a plain copy of the visible vault files in `stage`, which roughly doubles their disk use and needs the same privacy as the history. You can delete `stage.*` directories left by interrupted runs of earlier versions of the script.

For a full cold backup, stop the stack with `docker compose stop`. Back up the vault directory including hidden files, the pairing directory, `.env`, the history directory if enabled, and the Compose volumes for `couch`, `mirror-data` and `gateway-state`. Preserve file ownership and permissions. Store the backup privately on a second device, then run `docker compose up -d`. To restore, use the same Compose project name and configuration, restore these directories and volumes before startup, and rebuild with `docker compose up -d --build`. The observer recreates its socket. Keep your HTTPS routing configuration with your deployment records. External OIDC users also need their identity-provider registration.

## Test an installation

On a disposable deployment with its original default-deny policy, run:

```sh
docker compose exec -T gateway python - < tests/smoke.py
```

The check writes synthetic notes under a unique `Examples/Smoke-…` folder, uses a temporary in-process test identity, and removes its test permissions. It checks tool registration, reads and writes, a stale edit, deletion recovery, binary attachments, retry behavior, hidden files and replication to CouchDB. Verify browser OAuth and device pairing using steps 5 and 6.

To check conflict handling, the first command makes two temporary LiveSync CLI databases in the observer image write competing versions of a note under a unique `Examples/Conflict-…` folder and prints its path and the revision both versions started from. The second checks that the gateway reports the conflict and refuses ordinary writes, reads both versions, merges them, and verifies a single surviving revision whose decrypted content and mirror file equal the merged text. It also checks that a deletion based on the starting revision cannot move to the merged revision while the retired branch descends from it:

```sh
conflict=$(docker compose run --rm --no-deps -T -v /tmp -v "$PWD/tests/conflict_writers.cjs:/conflict.cjs:ro" --entrypoint node observer /conflict.cjs)
docker compose exec -T gateway python - "$conflict" < tests/conflict_merge.py
```

To check the delete retry described in [History, backup and recovery](#history-backup-and-recovery), the first command creates a note under a unique `Examples/Retry-…` folder and starts deleting it, stopping before the request reaches the observer. The second uses a temporary LiveSync CLI database in the observer image to change the note and change it back, then save a second file. The third checks that the retry is refused with "The branches changed", that reading the note again returns the revision the retry used, that the interrupted restore ID stays unconfirmed, and that an edit followed by a delete succeeds. It then deletes the second file and removes the folder. As after any agent delete and edit, the trash and edit archives keep their copies:

```sh
retry=$(docker compose exec -T gateway python - start < tests/delete_retry.py)
docker compose run --rm --no-deps -T -v /tmp -v "$PWD/tests/delete_retry.cjs:/retry.cjs:ro" --entrypoint node observer /retry.cjs "$retry"
docker compose exec -T gateway python - finish "$retry" < tests/delete_retry.py
```

To check conflict listing on a large database, run `tests/conflict_listing.sh` from the repository directory after the smoke test, whose encrypted chunks it copies. It writes 10,500 deleted placeholder documents per shard of the vault database plus 500, which is 21,500 with CouchDB's default of two shards. The conflict writers above then put a note under a unique `Examples/Listing-…` folder in conflict, so its row arrives after the first batch of 10,000 changes rows that the observer reads. It also writes 60 chunk documents with two branches each, copied from an existing chunk, which the listing counts as unclassified, so the list spans more than one page. Paging to the end must list the note once with both branches and count every chunk conflict once. Three concurrent `list_conflicts` calls must then return the same page while CouchDB's request log shows one scan of the changes feed, so keep CouchDB at its default log level. Finally, the script purges the synthetic documents, then merges and deletes the note and removes its folder. It reads the CouchDB administrator login from the `couchdb` container unless `COUCHDB_USER` and `COUCHDB_PASSWORD` are set. Before it writes, it prints its seed, the note path and a `tests/conflict_listing.sh clean SEED NOTE` command. On Ctrl-C or `SIGTERM` it starts its cleanup in the gateway container and waits for it. A second Ctrl-C stops the waiting and prints the command, while that cleanup keeps running in the container. If the script is killed, or says that cleanup did not finish, run the printed command: it stops any earlier run with that seed still running in the gateway container, removes the test permission rules of that seed's runs, purges the documents with that seed and checks the changes feed and document counts, then merges and deletes the note and removes its folder.

To test the provisioner, run `tests/provision.sh` from the repository directory with OpenSSL installed. It starts CouchDB without published ports in a separate Compose project named `COMPOSE_PROJECT_NAME` (`vault` when unset) followed by `-provision-test`, with a generated administrator password. It reads only `compose.yaml`, `tests/no_host_ports.yaml` and `tests/provision_test.yaml`, so `COMPOSE_FILE` and `compose.override.yaml` do not apply, and its pairing directory is a volume of that project instead of `PAIRING_DIR`. It refuses to start while that project has containers, volumes or networks, and prints the command that removes them. It checks a fresh database, reruns with the same keys, other keys and no keys, a rejected administrator login, and a rerun after the ownership marker write failed. It then removes its test container, the project and its volumes. If a second Ctrl-C interrupts that cleanup, it prints the command that removes what is left.

To test the history capture script, run `tests/history_capture.sh` on a Linux host with Bash, Git, rsync, flock and GNU coreutils. It snapshots a temporary vault and checks the first snapshot, an unchanged rerun, added, changed, removed and same-size edits, that hidden files and folders and symlinks stay out of history, that a hidden file left in the snapshot stage is removed, rsync exit codes 24 and 23 through a stub, and refused arguments. It then removes its temporary directory.

The provisioner and history capture tests use their own Compose project or temporary directory and remove it when they finish. The smoke, conflict merge, delete retry and conflict listing tests are for a throwaway stack. On a real vault, paired devices sync what these four leave, and CouchDB keeps the LiveSync documents of every file they write, including deletion records for the files they delete:

- The smoke test leaves its `Examples/Smoke-…` folder and files in the hidden trash, edit archive and log folders.
- The conflict merge leaves `Examples/Conflict-…/Note.md` with the merged text and one edit archive. If it fails, the note can stay in conflict.
- The delete retry removes its folder and leaves three trash copies and one edit archive. The copy from the interrupted delete stays unconfirmed, so `purge-trash` keeps it. If the test fails, `Examples/Retry-…/Note.md` and `Synced.md` can remain.
- The conflict listing leaves one trash copy of the deleted note. CouchDB keeps the note's deletion record, and its version chunks unless an earlier test stored the same text. Purging removes the synthetic documents, but the database file keeps their space, 17 to 57 MB per run in testing, until CouchDB's automatic compaction runs.

To compact the vault database right away, run:

```sh
docker compose exec -T couchdb sh -c 'printf "header = \"Authorization: Basic %s\"\n" "$(printf "%s:%s" "$COUCHDB_USER" "$COUCHDB_PASSWORD" | base64 -w0)" | curl -fsS -K - -H "Content-Type: application/json" -X POST http://localhost:5984/vault/_compact'
```

CouchDB answers `{"ok":true}` and compacts in the background.

CI runs the provisioner, smoke, conflict merge, delete retry and conflict listing tests on a fresh stack for every pull request and push to `main`, and runs the history capture test with the static checks.

The observer and provisioner use the pinned LiveSync CLI bundle to work with encrypted revisions and setup profiles. Updating the LiveSync image requires checking the corresponding bundle hash and retesting pairing, replication and conflict handling together.

[Dependabot](.github/dependabot.yml) checks weekly for updates to the gateway’s Python packages, the pytest packages of its test image, digest refreshes of its base image, the CouchDB image and the GitHub Actions used by CI. Python minor or major upgrades and LiveSync CLI upgrades are manual; see [Update dependencies](docs/deployment.md#update-dependencies). The gateway build verifies package hashes and installs wheels for Linux amd64 and arm64. Run the [gateway merge checks](docs/deployment.md#gateway-merge-checks) and the disposable smoke test before merging updates. To deploy an update, run `docker compose up -d --build` and then `docker compose restart observer`, because Compose keeps the running observer when only `sync/observer.cjs` changed, and the observer keeps running the previous script until it restarts.

## License

Copyright (C) 2026 Sasa Fajkovic <fajkovic.sasa@gmail.com>

Markdown Vault MCP is licensed under the [GNU Affero General Public License, version 3.0](LICENSE) (AGPL-3.0-only).
