# Rehearse a deployment

Use one Compose project per owner. Clone the repository, check out the revision you intend to run, and record `git rev-parse HEAD` in your own deployment records. Follow [Start a fresh vault](../README.md#start-a-fresh-vault) on an empty installation. Keep your notes, private preferences and credentials outside the source checkout or in its ignored local directories. Use a private operations repository for reviewed hostname, routing, backup and client setup instructions. Keep secret values in a password manager or encrypted recovery storage.

## Services and network routes

| Component | Provided by | Connection |
| --- | --- | --- |
| CouchDB and the one-shot provisioner | Compose | The default host listener is loopback on port 15984. Give devices a private HTTPS address reachable from their network. |
| LiveSync mirror and conflict observer | Compose | The mirror maintains plain files in the vault bind mount. The observer reads encrypted revisions and answers the gateway through a private Unix socket. |
| MCP gateway | Compose, built from source | Host loopback port 18080 by default. Forward the entire public HTTPS origin, including OAuth discovery and callback paths. Agents connect at `/mcp`. |
| HTTPS routes | Operator | Give devices private sync access and the gateway a public origin. The gateway handles owner sign-in by default. |
| History and backup | Operator | A Git capture script is included. Schedule it, select an independent backup destination and exercise recovery. |

An existing reverse proxy or tunnel can serve the gateway. For Cloudflare Tunnel, create a published hostname for the whole gateway origin. A tunnel process on the Docker host can reach `http://127.0.0.1:18080`. A sidecar on the gateway's Compose network would use `http://gateway:8080`. Configure the tunnel and DNS in your own account and store its credentials privately. Keep the device sync endpoint off the public route. [Cloudflare Tunnel setup](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel/)

The mirror and gateway continued using UID 16842 when the observer moved to that UID. Preserve numeric ownership when moving the vault or the `mirror-data` and `gateway-state` volumes. On upgrade, `docker compose up -d --build` runs a one-shot job that prepares the observer socket volume. The observer recreates the socket under UID 16842. Then run `docker compose restart observer`. The observer runs `sync/observer.cjs` from a bind mount, and its Compose configuration does not change when only that script changes, so `docker compose up -d --build` keeps the running container on the previous script. On Docker Desktop for Mac, a `git pull` or `git checkout` that replaces the file can also leave the observer unhealthy until it restarts.

The gateway limits OAuth traffic and reserves space on its state volume. [OAuth ingress and storage](oauth-storage.md)

## Vault storage on Unraid

Set `VAULT_DIR` to the share's path on its pool or array disk, such as `/mnt/cache/notes/vault` or `/mnt/disk1/notes/vault`, not the user share path `/mnt/user/notes/vault`. On Unraid 7.4.1, the gateway's start-up write check failed through a user share path served by the FUSE user share layer (`fuse.shfs`), which does not support renaming a file without replacing another, even though the folder was on a Btrfs pool. The same folder passed through its `/mnt/cache/...` pool path. An array disk path was not tested. An exclusive share was not tested.

Keep that share on a single pool or disk, with no mover between the pool and the array for it. The mover relocates files between them, so a file it moves would disappear from the pool or disk path that the mirror and gateway use.

## Verify a fresh installation

1. Use new empty directories and a unique Compose project name for a rehearsal. On a host already running a vault, choose unused `MCP_BIND_PORT` and `SYNC_BIND_PORT` in the rehearsal environment, and give the test its own routes and owner credentials. Run all Compose commands with the same project name.
2. Complete provisioning and start the stack. Run `docker compose ps`, check that CouchDB, the observer and the gateway are healthy and the mirror logs contain `LiveSync active`. When sync status is unknown, `docker compose logs observer` and `docker compose logs gateway` show a `reason=` code. Run the [disposable smoke check](../README.md#test-an-installation). It checks for 18 registered tools and reports whether file operations, permissions and replication passed. Synthetic files remain in the test vault.
3. On a new device, join an empty local vault using the generated setup URI and its wrapping passphrase. On a rootful Linux Docker host, use `sudo` to read the root-owned `device.uri` and `device.passphrase` files from the private pairing directory. Keep both files at mode 0600. Keep the app open for initial replication. Create a Markdown note and attach a small image beside it. Check that both paths and their bytes arrive in the server folder.
4. Sign in from each intended hosted agent and [grant the operations](../README.md#agent-permissions) you want to test. Have the agent read the note and replace one section. Confirm the change on the device. Take the device offline, edit, reconnect and confirm the agent can read the new line. Run a delete and restore on a disposable file if those operations will be enabled.
5. Take an independent cold backup and restore it before retiring another installation. Record the tested revision, fresh pairing and sign-in results, and the restored file counts and checksums.

## Update dependencies

Dependabot checks the gateway Python requirements, the test runner pins in `tests/gateway/requirements.txt`, digest refreshes of the gateway base image, the CouchDB image in the root Compose file and the GitHub Actions used by CI. Keep image tags and digests together.

Two upgrades are manual, and Dependabot does not propose them. For a Python minor or major version, change the base image in `gateway/Dockerfile` and refresh the lock below in the same pull request, replacing 3.15 with the new version in the instructions and the `--python` flag. For LiveSync CLI, change the `x-sync` image in `compose.yaml` and the bundle SHA-256 in `sync/observer.cjs` and `sync/provision.cjs` together. Review the observer's and provisioner's private API calls against the new CLI, then rerun the disposable smoke check before upgrading. CI fails when the bundle in the pinned image does not match both hashes.

For a manual Python lock refresh, use uv on Linux with Python 3.15. Copy the current pins to a temporary input and edit the packages you are updating. If the new version requires a transitive dependency change, adjust its pin as well. These commands were verified with uv 0.13.10. [uv lock documentation](https://docs.astral.sh/uv/pip/compile/)

```sh
lock_dir=$(mktemp -d)
awk '/^[[:alnum:]].*==/ {print $1}' gateway/requirements.txt > "$lock_dir/requirements.in"
"${EDITOR:-vi}" "$lock_dir/requirements.in"
uv pip compile --python 3.15 --only-binary :all: --generate-hashes --no-header --no-annotate \
  --output-file "$lock_dir/requirements.txt" "$lock_dir/requirements.in" &&
  cp "$lock_dir/requirements.txt" gateway/requirements.txt
```

Review changed pins and hashes, rebuild the gateway for Linux amd64 and arm64, and rerun the gateway merge checks and disposable smoke check.

`tests/gateway/requirements.txt` pins pytest, pluggy and iniconfig with wheel hashes for the test image. pytest's other dependencies, packaging and Pygments, come from the gateway lock, and the test image build fails when the installed packages do not fit together.

### Gateway merge checks

Run these tests on Linux from the repository root before merging gateway changes or dependency updates. They run with pytest in a test image built on the gateway image, so the gateway image itself does not contain pytest. The seven suites run in separate containers because each imports the gateway with different settings. The containers use synthetic credentials, an isolated network namespace and temporary storage. The 256 MiB tmpfs leaves room above the 128 MiB OAuth reserve. The second to last run repeats the OAuth test with private Tailscale approval configured, which checks that owner pages are served only on the private origin. The last run tests the policy command's `pending`, `approve` and `decline`, the section parser, how delete, restore and log entries resume after a crash, the removal of folders left empty and the `IGNORE.md` pattern rules.

```sh
(
  set -e
  gateway_image=markdown-vault-gateway:check
  test_image=markdown-vault-gateway-tests:check
  trap 'docker image rm "$test_image" "$gateway_image" >/dev/null 2>&1 || true' EXIT
  docker build --quiet --tag "$gateway_image" gateway
  docker build --quiet --build-arg GATEWAY_IMAGE="$gateway_image" --tag "$test_image" tests/gateway
  for test in local_oauth oauth_ingress hermes_share write_safety tool_surface folder_files settings; do
    docker run --rm --network none --read-only --tmpfs /tmp:size=256m,nosuid,nodev \
      -e HOME=/tmp -e FASTMCP_HOME=/tmp/auth "$test_image" python -m pytest "/tests/test_$test.py"
  done
  docker run --rm --network none --read-only --tmpfs /tmp:size=256m,nosuid,nodev \
    -e HOME=/tmp -e FASTMCP_HOME=/tmp/auth -e MCP_OWNER_URL=https://owner.example.test/notes-owner \
    -e MCP_OWNER_TAILSCALE_LOGIN=fixture@example.test -e MCP_OWNER_SUBJECT=test-owner \
    "$test_image" python -m pytest /tests/test_local_oauth.py
  docker run --rm --network none --read-only --tmpfs /tmp:size=256m,nosuid,nodev \
    -e HOME=/tmp -e FASTMCP_HOME=/tmp/auth "$test_image" python -m pytest \
    /tests/test_policy_cli.py /tests/test_sections.py /tests/test_recovery.py /tests/test_folder_pruning.py \
    /tests/test_ignore_rules.py
)
```

Each check is a named pytest test, so a failure names the check that failed. Checks that share a vault or a running gateway run in order, and once one of them fails, the rest of that chain are reported as skipped with the name of the test that failed. The suites that import gateway modules with their own settings carry the `own_process` mark. A pytest run that collects two of them stops before any test runs and names them, unless it selects no test from them or only lists the tests. Run pytest elsewhere than Linux and it skips every gateway test with a reason instead of running it, and exits with code 5. The block removes both images when it ends, whether or not the checks passed.

The [CI workflow](../.github/workflows/ci.yml) runs the same checks on every pull request and on every push to `main`. It also checks the observer and provisioner syntax, lints the history capture script, compiles the Python sources, validates the Compose file, runs the path rule cases in `tests/path_rules.json` against both the observer and the gateway, checks that values repeated across files agree using `tests/shared_values.py`, and compares the LiveSync bundle with the pinned hash.

The `static` job also lints the test shell scripts and runs `tests/history_capture.sh`. The `stack` job builds the images, runs `tests/provision.sh`, provisions a vault in the runner's temporary folder and starts the stack without published host ports. It then runs the smoke, conflict merge, delete retry and conflict listing tests from [Test an installation](../README.md#test-an-installation). It generates its CouchDB password in the job, uses no repository secrets, and prints the last 300 log lines of every service when a step fails or the run is cancelled.

## Recover the same installation

Pause editing and let device and mirror updates drain. Stop the services using `docker compose stop`. Back up the following as a single recovery point, preserving numeric ownership, permissions and hidden files. Keep the bundle encrypted, with its decryption key available independently.

| Include | Why |
| --- | --- |
| Vault bind mount and optional external history directory | Current files, [hidden gateway records](#hidden-gateway-records) needed for restore IDs, and Git versions |
| Pairing bind mount and `.env` | Device profile, wrapping material, database credentials and operator configuration |
| Named volumes `couch`, `mirror-data`, `gateway-state` | Encrypted revision database, mirror settings and sync state, gateway authorization and approval records |
| Source revision, Compose project name, bind paths and identity/routing records | Recreate the same image, volume mappings and external registration |

Restart the original after taking the snapshot. For a drill, restore into empty storage on an isolated host or project. Keep cloned credentials and databases unreachable from live devices. Restore the binds and named volumes before starting the services at the recorded revision. The observer recreates its socket. Verify visible paths and SHA-256 hashes against the backup, restore a disposable deleted file, retrieve an old Git version, and check the saved operation policy. Confirm a newly connected test replica receives both a note and attachment. [History and recovery commands](../README.md#history-backup-and-recovery)

### Hidden gateway records

The gateway keeps restore IDs, edit archives and log entry records in hidden directories at the vault root. Agent tools cannot list or open them by path. Back them up with the vault. These names and formats are stable. A later version renames them only together with a migration of existing records.

| Path | Contents |
| --- | --- |
| `.brain-mcp-trash/.receipt-key` | Random key that derives each restore ID from the deleted path and revision, so a retried delete returns the same ID. |
| `.brain-mcp-trash/ID` | The exact bytes of a deleted file, named by its 32-character restore ID. `purge-trash` removes it, and a restore moves it back. |
| `.brain-mcp-trash/ID.json` | The original path as a JSON string. A restore renames it to `ID.restored`. |
| `.brain-mcp-trash/ID.restored` | The original path as a JSON string after a restore, so a retried restore returns `already_restored`. |
| `.brain-mcp-trash/ID.base`, `ID.confirmed` | The CouchDB revision that was deleted and the revision of the deletion. A restore removes both. Deletions recorded by older versions have no `ID.base`: a retried delete returns `legacy_unverified`, a restore skips the check that CouchDB recorded the deletion, and `purge-trash` keeps their bytes. |
| `.brain-mcp-trash/ID.restoring` | A hard link to the deleted bytes from the start of a restore until it completes. |
| `.brain-mcp-edits/HASH.zip` | The file an edit replaced, named by the SHA-256 of its path and revision. See [History, backup and recovery](../README.md#history-backup-and-recovery). |
| `.brain-mcp-log/KEY` | The path and content SHA-256 of one log entry, named by the SHA-256 of its folder and entry ID, so a retry returns the same entry. A record imported from an older entry holds a null SHA-256 when its original content could not be verified, and a retry with that ID is refused. |
| `.brain-mcp-log/KEY.pending` | Log entry content staged before it moves into its folder. |
| `.brain-mcp-log/imported` | Marks that log entries written before these records existed were imported. |
| `.brain-write-RANDOM` | A temporary file in the folder being written, renamed into place or removed when the write ends. The start-up write check uses the same names in `.brain-mcp-edits`, `.brain-mcp-trash` or the vault root, and removes them. A leftover from a crash in `.brain-mcp-edits` is removed on the next archive scan. Elsewhere, delete it while the gateway is stopped. |

### Volume archive example for a Linux Docker host

Run this from the Compose directory with `jq` available on the Linux host. Use the actual project name shown by `docker compose ls`. Run with permission to read every file and preserve numeric owners. Set `backup_dir` to a new, absolute staging path on private encrypted storage. The example assumes the default bind mounts under `local/`. Archive any custom bind sources and optional history directory separately. The tar files contain plaintext credentials and note data.

```sh
set -eu
umask 077
: "${COMPOSE_PROJECT_NAME:?Export the existing Compose project name}"
: "${backup_dir:?Set a new absolute private backup path}"
mkdir -m 700 "$backup_dir"
helper_image=$(docker compose config --format json | jq -er .services.mirror.image)
docker compose stop
tar --numeric-owner -cpf "$backup_dir/host.tar" .env local
for volume in couch mirror-data gateway-state; do
  name="${COMPOSE_PROJECT_NAME}_$volume"
  docker volume inspect "$name" >/dev/null
  docker run --rm --network none --user 0:0 \
    --mount "type=volume,source=$name,target=/data,readonly,volume-nocopy" \
    --mount "type=bind,source=$backup_dir,target=/backup" \
    --entrypoint tar "$helper_image" -C /data -cpf "/backup/$volume.tar" .
done
docker compose up -d
```

If archiving fails, keep the partial backup marked incomplete and restart the existing services after investigating. Save the source revision and external recovery records alongside the sealed backup.

On a separate Docker host, check out the same revision and use the same project name. Keep the restored service isolated from live devices. From a fresh checkout, extract the trusted backup with Linux tar and run the following. Use empty, newly created destination volumes. For custom paths or history, restore those binds to their recorded locations before starting services.

```sh
set -eu
: "${COMPOSE_PROJECT_NAME:?Export the recorded Compose project name}"
: "${backup_dir:?Set the absolute verified backup path}"
tar --numeric-owner -xpf "$backup_dir/host.tar"
docker compose create --build
helper_image=$(docker compose config --format json | jq -er .services.mirror.image)
for volume in couch mirror-data gateway-state; do
  name="${COMPOSE_PROJECT_NAME}_$volume"
  docker volume inspect "$name" >/dev/null
  docker run --rm --network none --user 0:0 \
    --mount "type=volume,source=$name,target=/data,volume-nocopy" \
    --mount "type=bind,source=$backup_dir,target=/backup,readonly" \
    --entrypoint tar "$helper_image" -C /data -xpf "/backup/$volume.tar"
done
docker compose up -d
docker compose ps
```

## Start fresh with existing notes

Fresh provisioning generates new identities and encryption material. At cutover, freeze all writers, reconcile conflicts and take a final independently recoverable backup. Record a manifest of every visible path and checksum. Import the current notes and attachments once through one writable vault or paired client. Use fresh, empty vaults when pairing the remaining devices. Compare the replacement and a synced replica with the manifest before resuming edits. Retain the old backup privately for historical revisions, trash and rollback.

## Optional Obsidian clients and settings

The stack works with ordinary files. Obsidian's desktop and mobile apps can pair with the same sync database. Self-hosted LiveSync can also synchronize selected hidden settings files. Review the contents of each file, initialize the source and each receiver deliberately, and test on a disposable pair first. Workspaces, plugin credentials and device connection profiles should remain device-local. App-wide settings live outside the vault. [Hidden File Sync guide](https://github.com/vrtmrz/obsidian-livesync/blob/1.0.52/docs/tips/hidden-file-sync.md) · [Obsidian storage](https://obsidian.md/help/data-storage)


## Prometheus metrics

Include `-f compose.yaml -f compose.metrics.yaml` in your Compose command to enable the optional gateway exporter. Scrape `http://127.0.0.1:9091/metrics` from the Docker host. For a containerized Prometheus, use a private monitoring interface reachable from the scraper. The exporter has no application authentication. Keep its port private and point public ingress only at the MCP listener. Omit the overlay to leave metrics disabled.

| Metric | Meaning |
| --- | --- |
| `vault_mcp_tool_calls_total{tool,outcome}` | Completed tool calls by registered name and outcome |
| `vault_mcp_tool_duration_seconds` | Histogram of elapsed gateway tool execution time by tool, including policy and sync waits within the call |
| `vault_mcp_files{kind}` | Count of visible regular files, grouped into Markdown notes and attachments |
| `vault_mcp_file_bytes{kind}` | Logical size in bytes for each group |
| `vault_mcp_inventory_last_success_timestamp_seconds` | Completion time of the latest successful inventory |
| `vault_mcp_inventory_errors_total` | Failed inventory scans since the gateway started |

Inventory refreshes at startup and 60 seconds after each scan. Scrapes read the latest snapshot. Hidden paths and symlinks are excluded. A failed scan retains the previous snapshot. File names, contents, paths, account identifiers and request arguments are excluded from labels. Request counters reset on restart. A latency quantile needs calls during its query window.
