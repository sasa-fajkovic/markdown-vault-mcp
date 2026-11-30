# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- A CI workflow that builds the gateway and runs the merge checks on every pull request, including the private Tailscale approval path, together with static checks and a check that the LiveSync bundle matches its pinned hash.
- A security policy for private vulnerability reports, and a contributing guide.
- Every tool declares `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`, so clients can tell reads from overwrites and know which calls are safe to retry.
- `MCP_EXTRA_INSTRUCTIONS` appends operator text to the server instructions. `MCP_REJECTED_FOLDER_NAMES` lists folder names agents may not create.
- Headings underlined with `=` or `-` characters are sections, alongside `#` headings.
- `sync_status` and the observer and gateway logs give a reason code when sync status is unknown, such as `couchdb_auth` or `database_missing`.
- The observer answers `GET /health`, and Compose healthchecks cover the observer and the gateway.
- `OAUTH_CLIENT_IP_HEADER` names the proxy header that carries the client address, for request budgets per address.
- The gateway logs one `notes.audit` line for every agent tool call, with the connection, tool, paths, revisions, policy decision and outcome but no note content, and logs rejected bearer tokens on `/mcp` at most once a minute instead of FastMCP's line for each one.
- `policy.py purge-edits --allow-recent` removes edit archives younger than seven days.
- `MCP_EDIT_RETENTION_DAYS`, 30 by default, sets how many days edit archives are kept. `MCP_EDIT_ARCHIVE_MAX_GB`, 10 by default, caps their total size. `0` keeps archives forever or removes the cap.
- `tests/settings.py` checks every start-up problem, its order and text, and the defaults.
- `tests/path_rules.json` lists vault paths that the observer and the gateway must both accept or both refuse, and the longest path each accepts, and CI runs it against each. CI also fails when a value repeated across the gateway, sync scripts, Compose, CI and docs differs between copies, such as the 4 MiB limit, the path length limit, UID 16842, the observer socket and deadlines, the mount paths, the settings table and each setting's default, and names the file and line of each copy that differs.
- `tests/tool_surface.py` checks the tool annotations and settings. `tests/conflict_writers.cjs` and `tests/conflict_merge.py` test a conflict merge with two real LiveSync writers.
- Tool errors start with a stable code in square brackets, such as `[stale_revision]` or `[no_rule]`, followed by the explanation, so agents and scripts can tell outcomes apart without parsing prose. The README lists the codes, the server instructions mention them, and the audit log records the code as `code`.

### Changed

- Dependabot also updates the GitHub Actions used by CI. It no longer proposes Python minor or major upgrades of the gateway base image, or LiveSync CLI image updates; these are made by hand.
- The gateway image copies every Python module in `gateway/`, so a new module needs no change to the Dockerfile or `.dockerignore`.
- The gateway base image is Debian trixie instead of bookworm, and CouchDB is pinned as `couchdb:3.5.3` with an unchanged digest, so Dependabot updates name the CouchDB version.
- The Excalidraw sentence in the server instructions and the rejection of `Attachments` folders are no longer defaults. Set `MCP_EXTRA_INSTRUCTIONS` and `MCP_REJECTED_FOLDER_NAMES` to keep them.
- Creating, moving, restoring or logging to a name that differs from an existing file or non-empty folder only by letter case or Unicode form is refused, as is a new name ending in a dot or space. A rename that changes only case goes through an intermediate name.
- Creating a name is refused, retryably, while the sync server still holds a live file under it.
- An edit that leaves the bytes unchanged writes nothing and creates no archive. New edit archives are Deflate-compressed.
- Upgrade note: on the first archived agent edit after the upgraded gateway starts, edit archives whose file modification time is more than 30 days old are deleted, including those kept by an earlier version. Add `MCP_EDIT_RETENTION_DAYS=0` to `.env` before `docker compose up -d --build` to keep them.
- Upgrade note: the gateway now stops at start-up, with a message naming the folder and the fix, when it cannot create, rename without replacing or hard-link a file in the vault, so a read-only vault that used to serve reads, or a filesystem without hard links where only restores used to fail, now keeps it from starting. Before `docker compose up -d --build`, check that the vault is mounted read-write, is writable by UID 16842, has free space and inodes, and is on a filesystem with hard links such as ext4, XFS or Btrfs.
- Edit archives no longer have a limit of 256 files, and their size cap is 10 GB instead of 256 MiB. An edit that would exceed the cap is refused and removes nothing. The gateway no longer deletes the oldest week-old archives to make room.
- Edits list the archive directory on the first archived edit after start, then hourly, or when an edit would reach the cap, instead of every time.
- The `purge-edits` cutoff error names `--older-than-days` instead of "retention".
- The ten-minute approval window starts when the owner decides, for approvals and declines alike.
- Observer requests have deadlines shorter than the gateway's wait.
- An interrupted first provisioning run can be resumed.
- `history/capture.sh` keeps a persistent `stage/` copy of the visible vault in the history directory and compares file contents.
- The deployment guide lists the hidden gateway records in the vault and states that their names and formats change only with a migration.
- The auth database carries a schema version, and a database from a newer gateway is refused.
- The tool descriptions and the README describe underlined headings, unchanged edits, unreadable folder instructions, the distinct-name rule and the sign-in limits.
- Refused calls no longer make FastMCP log an ERROR line with a traceback, which included file names and approval request IDs. Only unexpected failures are logged that way, including faults in the gateway's own hidden folders and records, and they reach the agent as `[internal_error]` followed by the same text as before, with two exceptions. A gateway record that changes while it is read now says so instead of asking for the latest revision. A trash receipt or log entry record whose path is not a vault path now says `Expected a vault path in the trash receipt` or `Expected a vault path in the log entry record` instead of `Use a relative vault path with visible file and folder names` or Python's wording, such as `'int' object has no attribute 'split'`.
- Errors that used to pass on Python's own wording now explain themselves: a missing path, a path through a file or a symbolic link to a folder, an existing target, a folder or symbolic link read as a file, invalid base64, an unknown restore ID and a malformed log entry ID. A read of a file over 4 MiB says `File exceeds 4 MiB`, as a write does, and a path that is not a regular file says so.
- A call with no rule for its operation says that no rule is configured and asks the agent to have the owner add one. It stays distinct from a `deny` rule and from a pending or declined approval.
- A write blocked because the sync setup needs the owner, such as rejected CouchDB credentials, says so instead of asking the agent to retry.
- The audit log derives `outcome` from the code. These calls change `outcome`:

  | Call | Before | Now |
  | --- | --- | --- |
  | An argument the tool itself checks is out of range or malformed, such as an offset, limit, line, column, section ID, search term, bookmark, restore ID, log entry ID or a section tool's non-Markdown path | `refused` | `invalid_argument` |
  | A folder or symbolic link in the agent's path read as a file | `error` | `refused` |
  | `The restore path changed` | `refused` | `stale_revision` |
  | `The remote path changed after deletion` on restore | `refused` | `conflict` |
  | Any call the observer answers with 409, such as `list_conflicts`, `read_conflict_versions`, `merge_conflict` or `delete_file` | `error` | `conflict` |
  | Any call the observer answers with 413 or 422 | `error` | `refused` |
  | The observer or CouchDB cannot answer, including the check before a write | `error` | `unavailable` |
  | A missing vault root, archived bytes missing for an older delete receipt, or a file or symbolic link in place of a hidden gateway folder, except as in the next row | `not_found` | `error` |
  | A file or a symbolic link to a file in place of the trash folder | `conflict` | `error` |
  | A gateway record that changes while it is read | `stale_revision` | `error` |
  | A failed internal check or any other uncoded `ValueError`, such as corrupt, oversized or irregular records in the gateway's trash, log entry store or edit archive, a trash receipt or log entry record whose path is a string but not a vault path, or mismatched receipts | `refused` | `error` |

  The `error` field changes from `RuntimeError` to `ObserverUnavailable` for the check before a write and to `ObserverRefused` for observer 409, 413 and 422 replies, from `UnicodeDecodeError` to `ValueError` for section tools on a file that is not UTF-8, from `FileChanged` to `ValueError` for a gateway record that changes while it is read, and from `AttributeError` to `ValueError` for a trash receipt or log entry record whose path is not a string.
- Upgrade note: every tool error text now starts with `[code] `. Refusals that began with `Error calling tool 'name': ` drop that prefix, unexpected failures keep it after `[internal_error] `, and invalid arguments and unknown tools, which had no prefix, gain only the code. Some sentences changed. Update any script or client that matches the old prefix or sentences, and match on the code instead. Alerts that count FastMCP ERROR lines now see only unexpected failures. Use the audit log's `outcome` and `code` for refused calls.
- The gateway reads and checks every setting in one module. An invalid configuration stops start-up with one line per problem, each naming the variable to change, with an invalid `MCP_AUTH_MODE` first. The README lists every setting with its default under [Settings](README.md#settings). The same configurations start as before, except two that are now refused: an `MCP_PUBLIC_URL` without a valid hostname, such as `https:///notes`, which used to start unless private approval was configured, and a name in `MCP_REJECTED_FOLDER_NAMES` longer than the 4088-byte path limit.
- `MCP_OWNER_SOCKET` is no longer read. The owner socket is always `/state/owner.sock`, the path in the Tailscale Serve command, and Compose never passed the variable.
- Upgrade note: an invalid `OAUTH_MIN_FREE_BYTES` or `OAUTH_MIN_FREE_INODES`, or an invalid `OAUTH_CLIENT_IP_HEADER` in `oidc` mode, now stops the gateway with exit code 1 before it serves, instead of exit code 3 after `Application startup failed`. `local_auth.py` commands now refuse an invalid `OAUTH_MIN_FREE_BYTES` or `OAUTH_MIN_FREE_INODES` too.
- Upgrade note: these start-up errors have new text: `Configure VAULT_OWNER for local authentication or OIDC_SUBJECT for external authentication`, `Configure HTTPS origins for the issuer and the MCP gateway`, `Private gateway approval requires local authorization`, `Configure a distinct private HTTPS origin, Tailscale login and local owner together`, `OAuth free space thresholds must be nonnegative`, `Unexpected identity provider` for an unknown `OIDC_PROVIDER`, `KeyError: 'MCP_PUBLIC_URL'`, and Python's `invalid literal for int()` for a threshold. `Set OAUTH_CLIENT_IP_HEADER to the name of one HTTP header` now continues with the accepted characters. Update any alert that matches the old text.

### Fixed

- A leading byte order mark no longer hides the first heading, and is preserved on write.
- `replace_section` refuses a replacement that would change a heading outside the selected section.
- One unreadable `AGENTS.md` no longer breaks reads below it. Its entry comes back with null content and an error.
- Listings skip names the other tools reject, and a folder that cannot be read is listed with an error.
- `MCP_AUTH_MODE` is checked before the owner settings, so a value such as `Local` is reported as an unknown mode, and OIDC and migration modes name a missing `OIDC_ISSUER`, `OIDC_ID` or `OIDC_SECRET` and say when `OIDC_ID` selected OIDC mode.
- `read_file` on a file that is not UTF-8 says to read it as base64.
- Reading a folder as a file, such as `read_file` on a folder, no longer leaves a file descriptor open on each call.
- `list_sections`, `read_section` and `replace_section` on a Markdown file that is not UTF-8 say to read it as base64 instead of returning a raw decoding error.
- Creates, edits and moves sync the parent directory after the rename.
- In OIDC mode the gateway starts with a warning if fastmcp renames its expired-state cleanup.
- When the vault cannot take a lock, an exclusive rename or a hard link, the start-up message also says, on Unraid, to point `VAULT_DIR` at the pool or disk path instead of `/mnt/user/...`. On Unraid 7.4.1 a user share path failed the check even with its folder on a Btrfs pool. The README and the deployment guide describe where to keep the vault on Unraid.
- A vault path longer than 4088 bytes in UTF-8 is refused with `invalid_path` and a sentence stating the limit. The mirror opens each file by its absolute path under `/vault/`, which Linux limits to 4095 bytes. A file the gateway created at 4089 to 4095 bytes stopped the mirror's file watching: the mirror restarted in a loop and synced no file until that one was removed. Longer paths were refused with `[sync_unavailable]` and advice to retry on create and move, and gave `[not_found]` or `[internal_error]` on read.

### Security

- The Connect approval page shows the name the client registered with, quoted and labelled self-reported, and when the client registered, in UTC and as an age. The name is escaped, cleared of control, text-direction and invisible characters and cut to 64 characters. A missing or implausible value shows "not provided". **Connections** shows the same for each connection.
- A `/token` request draws on its own client's budget only with a token or code issued to that client, so junk requests no longer delay a connected client.
- Five wrong passwords end a sign-in page. After three failures the gateway waits 1 to 60 seconds before the next password check.
- A browser that has signed in before keeps its own failure count and sign-in budget through a signed known-device cookie.
- Sign-ins, failures, throttling, grants and revocations are logged on `notes.auth` without secrets.
- The CouchDB healthcheck no longer puts the password in process arguments.

[Unreleased]: https://github.com/sasa-fajkovic/markdown-vault-mcp/commits/main
