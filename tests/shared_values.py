"""Fails when a value repeated across the gateway, sync scripts, Compose, CI and docs differs between its copies."""
import json
import math
import re
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gateway"))

import config
import conflicts
import files
import vaults

MIB_COPIES = (
    ("gateway/files.py", r'"File exceeds (\d+) MiB"'),
    ("gateway/files.py", r'"Expected a regular file of at most (\d+) MiB"'),
    ("gateway/files.py", r"folder instructions as a regular UTF-8 file of at most (\d+) MiB"),
    ("gateway/log_entries.py", r'"File exceeds (\d+) MiB"'),
    ("gateway/server.py", r'"The merged note exceeds (\d+) MiB\."'),
    ("sync/observer.cjs", r'"The merged note exceeds (\d+) MiB\."'),
    ("README.md", r"The per-file limit is (\d+) MiB"),
)
UID_COPIES = (
    ("gateway/files.py", r"owned and writable by UID (\d+)"),
    ("README.md", r"Host directory of the vault files, owned by UID (\d+)\."),
    ("docs/deployment.md", r"The mirror and gateway continued using UID (\d+) when"),
    ("docs/deployment.md", r"The observer recreates the socket under UID (\d+)\."),
    ("tests/provision.cjs", r"^const MIRROR_UID = (\d+);$"),
)
SETTING_DEFAULTS = {
    "MCP_EDIT_RETENTION_DAYS": ("EDIT_RETENTION_DAYS", config.EDIT_RETENTION_DAYS),
    "MCP_EDIT_ARCHIVE_MAX_GB": ("EDIT_ARCHIVE_MAX_GB", config.EDIT_ARCHIVE_MAX_GB),
    "MCP_READ_MAX_CHARS": ("READ_MAX_CHARS", config.READ_MAX_CHARS),
    "OAUTH_MIN_FREE_BYTES": ("OAUTH_MIN_FREE_BYTES", config.OAUTH_MIN_FREE_BYTES),
    "OAUTH_MIN_FREE_INODES": ("OAUTH_MIN_FREE_INODES", config.OAUTH_MIN_FREE_INODES),
    "OIDC_PROVIDER": ("OIDC_PROVIDERS", config.OIDC_PROVIDERS[0]),
}

problems = []
checked = 0


def text(path):
    return (ROOT / path).read_text(encoding="utf-8")


def matches(pattern, path):
    return [(f"{path}:{number}", match[1] if match.re.groups == 1 else match.groups())
            for number, line in enumerate(text(path).splitlines(), 1) for match in re.finditer(pattern, line)]


def every(pattern, path):
    found = matches(pattern, path)
    if not found:
        problems.append(f"{path} no longer matches {pattern!r}. Update tests/shared_values.py to the new form.")
    return found


def one(pattern, path):
    found = every(pattern, path)
    return found[0] if found else (path, None)


def defined(path, name):
    return one(rf"^({name}) = ", path)[0]


def parent(found):
    where, path = found
    return where, str(PurePosixPath(path).parent) if path else None


def same(what, reference, *copies):
    global checked
    checked += len(copies)
    where, expected = reference
    wrong = [(place, value) for place, value in copies if value != expected]
    if len(wrong) > 1 and len(wrong) == len(copies) and all(value == wrong[0][1] for _, value in wrong):
        problems.append(f"{what}: the reference {where} has {expected!r}, but all {len(wrong)} copies have {wrong[0][1]!r}. "
                        f"If {where} changed on purpose, update {', '.join(place for place, _ in wrong)}.")
    else:
        problems.extend(f"{what}: {place} has {value!r}, but the reference {where} has {expected!r}." for place, value in wrong)


def service(name):
    return compose["services"][name]


def at(name, needle=None):
    lines = text("compose.yaml").splitlines()
    start = lines.index(f"  {name}:")
    end = next((number for number in range(start + 1, len(lines)) if not lines[number].startswith("   ")), len(lines))
    for number in [*range(start, end), *range(len(lines))] if needle is not None else []:
        if str(needle) in lines[number]:
            return f"compose.yaml:{number + 1}"
    return f"compose.yaml:{start + 1}"


def mounts(name, source=None, kind=None):
    targets = [volume["target"] for volume in service(name).get("volumes", [])
               if (source is None or volume.get("source") == source) and (kind is None or volume["type"] == kind)]
    return at(name, f":{targets[0]}" if targets else None), targets


def option(name, flag):
    command = service(name)["command"]
    value = command[command.index(flag) + 1] if flag in command else None
    return at(name, f'"{flag}", "{value}"'), value


def inside(name, key, pattern):
    value = service(name)[key]
    joined = " ".join(value["test"] if key == "healthcheck" else value)
    return [(at(name, match[0]), match[1]) for match in re.finditer(pattern, joined)]


def ports(name):
    return [(at(name, f':{entry["target"]}"'), entry["target"]) for entry in service(name)["ports"]]


def longest(size):
    pairs = (size - 1) // 2
    return "a/" * pairs + "b" * (size - 2 * pairs)


def check_file_limit():
    where, factors = one(r"const LIMIT = ([\d *]+);", "sync/observer.cjs")
    limit = (defined("gateway/files.py", "LIMIT"), files.LIMIT)
    same("Per-file limit in bytes", limit, (where, math.prod(int(f) for f in (factors or "0").split("*"))))
    same("Per-file limit in MiB", (limit[0], files.LIMIT // 2 ** 20),
         *((where, int(value)) for path, pattern in MIB_COPIES for where, value in every(pattern, path)))


def check_path_rules():
    global checked
    rules = json.loads(text("tests/path_rules.json"))
    size = rules["gateway_max_path_bytes"]
    cases = ([(path, True) for path in rules["accepted"]] + [(path, False) for path in rules["rejected"]]
             + [(part * times + tail, False) for part, times, tail in rules["rejected_repeats"]]
             + [(longest(size), True), (longest(size) + "c", False)])
    for path, accepted in cases:
        checked += 1
        try:
            files.path_parts(path)
            refused = False
        except ValueError:
            refused = True
        if refused == accepted:
            shown = repr(path) if len(path) <= 60 else f"{path[:40]!r}... of {len(path.encode(errors='surrogatepass'))} bytes"
            problems.append(f"Path rule: gateway/files.py path_parts {'refuses' if refused else 'accepts'} {shown}, "
                            f"which tests/path_rules.json {'accepts' if accepted else 'rejects'}.")
    vault_where, vault = option("mirror", "--vault")
    limit_where, limit = one(r'"gateway_max_path_bytes": (\d+)', "tests/path_rules.json")
    same("Longest vault path in bytes, 4095 minus the mirror's --vault folder and a slash, because the mirror opens absolute paths",
         (vault_where, 4095 - len(f"{vault}/")), (defined("gateway/files.py", "MAX_PATH_BYTES"), files.MAX_PATH_BYTES),
         (limit_where, int(limit or 0)),
         *((where, int(value)) for pattern in (r"A path can be at most (\d+) bytes in UTF-8\.", r"\| `invalid_path` \| .* longer than (\d+) bytes \|")
           for where, value in every(pattern, "README.md")))
    same("Observer path length limit in bytes", one(r'"observer_max_path_bytes": (\d+)', "tests/path_rules.json"),
         one(r"Buffer\.byteLength\(path\) <= (\d+)", "sync/observer.cjs"))
    same("Longest file or folder name in bytes on ext4, XFS and Btrfs", (defined("gateway/files.py", "MAX_NAME_BYTES"), files.MAX_NAME_BYTES),
         *((where, int(value)) for pattern in (r"Each file or folder name can be at most (\d+) bytes", r"longer than the vault's filesystem allows, (\d+) bytes")
           for where, value in every(pattern, "README.md")))


def check_observer_socket():
    socket = (one(r'return "(/run/[^"]+)"', "gateway/vaults.py")[0], vaults.socket_path())
    same("Observer socket", socket, one(r'const SOCKET = "([^"]+)";', "sync/observer.cjs"))
    folder = parent(socket)
    for name in ("gateway", "observer", "observer-socket-init"):
        same("Observer socket folder", (folder[0], [folder[1]]), mounts(name, "observer-socket"))
    same("Observer socket folder", folder, *inside("observer-socket-init", "entrypoint", r"(/run/[\w./-]+)"))


def check_deadlines():
    global checked
    deadlines_where, deadlines = one(r"const DEADLINES = (\{[^}]*\});", "sync/observer.cjs")
    deadlines = json.loads(deadlines or "{}")
    observer_where, observer_default = one(r"DEADLINES\[route\] \?\? (\d+)", "sync/observer.cjs")
    gateway_where, gateway_default = one(r"TIMEOUTS\.get\(endpoint, (\d+)\)", "gateway/conflicts.py")
    timeouts = defined("gateway/conflicts.py", "TIMEOUTS")
    same("Routes with their own deadline", (timeouts, sorted(conflicts.TIMEOUTS)), (deadlines_where, sorted(deadlines)))
    for route, seconds, milliseconds, places in [
            (route, seconds, deadlines.get(route), (timeouts, deadlines_where)) for route, seconds in conflicts.TIMEOUTS.items()] + [
            ("other routes", int(gateway_default or 0), int(observer_default or 0), (gateway_where, observer_where))]:
        checked += 1
        if milliseconds is None or seconds * 1000 <= milliseconds:
            problems.append(f"Deadline for {route}: the gateway waits {seconds} s at {places[0]}, which must be "
                            f"longer than the observer's {milliseconds} ms at {places[1]}.")


def check_gateway_port():
    where, port = one(r'mcp\.run\(transport="http", host="0\.0\.0\.0", port=(\d+)', "gateway/server.py")
    same("Gateway port", (where, int(port or 0)), *ports("gateway"),
         *((place, int(value)) for place, value in inside("gateway", "healthcheck", r"'127\.0\.0\.1', (\d+)")))


def check_uid():
    user = one(r"^USER (\d+:\d+)$", "gateway/Dockerfile")
    same("Vault UID:GID", user, one(r"chown (\d+:\d+) /state", "gateway/Dockerfile"),
         one(r"^USER (\d+:\d+)$", "tests/gateway/Dockerfile"),
         *((at(name, f'user: "{service(name)["user"]}"'), service(name)["user"]) for name in ("mirror", "observer")),
         *inside("observer-socket-init", "entrypoint", r"chown (\d+:\d+)"),
         *((where, f"{owner}:{group}") for where, (owner, group) in every(r"chownSync\(\w+, (\d+), (\d+)\)", "sync/provision.cjs")),
         *((where, f"{owner}:{group}") for path in ("README.md", ".github/workflows/ci.yml")
           for where, (owner, group) in every(r"install -d -m 0700 -o (\d+) -g (\d+)", path)),
         *every(r"docker run --rm --network none --user (\d+:\d+)", ".github/workflows/ci.yml"))
    same("Vault UID", (user[0], user[1].split(":")[0] if user[1] else None),
         *(found for path, pattern in UID_COPIES for found in every(pattern, path)))


def check_state():
    state = one(r"\bHOME=(/\S+)", "gateway/Dockerfile")
    auth = one(r"FASTMCP_HOME=(/\S+)", "gateway/Dockerfile")
    socket = one(r'OWNER_SOCKET = Path\("([^"]+)"\)', "gateway/private_owner.py")
    where, targets = mounts("gateway", "gateway-state")
    same("Gateway state folder", state, (where, targets[0] if targets else None), one(r"mkdir -p (/\S+)", "gateway/Dockerfile"),
         parent(auth), parent(socket), parent(one(r'DATABASE_PATH = Path\("([^"]+)"\)', "gateway/policy.py")),
         one(r'\.Destination "(/[^"]+)"', "README.md"))
    served_where, served = one(r"unix:\$state_dir/([\w.-]+)", "README.md")
    same("Owner socket", socket, (served_where, f"{state[1]}/{served}"), one(r"`(/\S+owner\.sock)`", "docs/request-flows.md"))
    same("OAuth home", auth, *every(r"`(/[\w/-]+)/(?:local-oauth\.sqlite|oauth-proxy)`", "docs/oauth-storage.md"))


def check_vault():
    vault = (one(r'return Path\("(/[^"]+)"\)', "gateway/vaults.py")[0], str(vaults.root()))
    for name in ("gateway", "mirror"):
        same("Vault mount", (vault[0], [vault[1]]), mounts(name, kind="bind"))
    same("Vault mount", vault, option("mirror", "--vault"))


def check_mirror_settings():
    settings = one(r'readFileSync\("(/[^"]+settings\.json)"', "sync/observer.cjs")
    _, folder = one(r'const folder = "(/[^"]+)";', "sync/provision.cjs")
    name_where, name = one(r'join\(folder, "([^"]+)"\)', "sync/provision.cjs")
    same("Mirror settings file", settings, option("mirror", "--settings"), (name_where, f"{folder}/{name}"))
    for service_name in ("mirror", "observer", "provision"):
        same("Mirror settings folder", (settings[0], [parent(settings)[1]]), mounts(service_name, "mirror-data"))


def check_couchdb():
    url = one(r'const local = "([^"]+)";', "sync/provision.cjs")
    same("Mirror CouchDB URL", url, one(r'couchDB_URI !== "([^"]+)"', "sync/observer.cjs"))
    parts = urlsplit(url[1] or "")
    if parts.hostname not in compose["services"]:
        problems.append(f"Mirror CouchDB URL: {url[0]} has {url[1]!r}, which names no service in compose.yaml.")
    same("CouchDB port", (url[0], parts.port), *ports("couchdb"),
         *((place, int(value)) for place, value in inside("couchdb", "healthcheck", r"localhost:(\d+)")))


def check_pairing():
    folder = one(r'const dir = "(/[^"]+)";', "sync/provision.cjs")
    _, targets = mounts("provision", kind="bind")
    targets = [target for target in targets if target != "/setup.cjs"]
    same("Pairing folder", (folder[0], [folder[1]]), (at("provision", f":{targets[0]}" if targets else None), targets))


def check_bundle():
    observer, provision = "sync/observer.cjs", "sync/provision.cjs"
    bundle = one(r'const file = "(/[^"]+)";', observer)
    same("LiveSync bundle", bundle, one(r'const file = "(/[^"]+)";', provision),
         *every(r'readFileSync\("(/[^"]+)"', ".github/workflows/ci.yml"))
    same("LiveSync bundle folder", parent(bundle),
         *(found for path in (observer, provision) for found in every(r'_nodeModulePaths\("(/[^"]+)"\)', path)))
    same("LiveSync bundle SHA-256", one(r'"([0-9a-f]{64})"', observer), one(r'"([0-9a-f]{64})"', provision))
    same("LiveSync image", *((at(name, service(name)["image"]), service(name)["image"]) for name in ("observer", "provision", "mirror")))


def check_conflict_scan():
    query = r"_changes\?style=all_docs&limit=(\d+)&seq_interval=(\d+)&since="
    observer = one(query, "sync/observer.cjs")
    same("Conflict scan query", observer,
         *(found for path in ("tests/conflict_listing.py", "tests/conflict_listing.sh") for found in every(query, path)))
    same("Conflict scan batch", (observer[0], observer[1][0] if observer[1] else None),
         one(r"^BATCH = (\d+)$", "tests/conflict_listing.py"))


def check_settings():
    read = set(re.findall(r'"((?:MCP|OIDC|OAUTH|VAULT)_[A-Z_]+)"', text("gateway/config.py")))
    interpolated = set(re.findall(r"\$\{([A-Z_]+)", text("compose.yaml")))
    example = set(re.findall(r"^([A-Z_]+)=", text(".env.example"), re.MULTILINE))
    documented = {}
    section = False
    for number, row in enumerate(text("README.md").splitlines(), 1):
        section = row == "## Settings" if row.startswith("## ") else section
        cells = row.split(" | ")
        if section and row.startswith("| `") and len(cells) > 2:
            names, defaults = re.findall(r"`([A-Z_]+)`", cells[0]), re.findall(r"`([^`]+)`", cells[1])
            if len(defaults) != len(names):
                defaults = [{"Required": "Required", "Empty": ""}.get(cells[1])] * len(names)
            documented.update((name, (f"README.md:{number}", default)) for name, default in zip(names, defaults))
    for name in sorted(read - set(service("gateway")["environment"])):
        problems.append(f"Setting {name} is read in gateway/config.py but compose.yaml does not pass it to the gateway.")
    for name in sorted((read | interpolated | example) - set(documented)):
        problems.append(f"Setting {name} is missing from the README Settings table.")
    for name in sorted(set(documented) - read - interpolated):
        problems.append(f"Setting {name} is in the README Settings table, but neither gateway/config.py nor compose.yaml reads it.")
    for name, readme in sorted(documented.items()):
        copies = [readme] if readme[1] is not None else []
        copies += [(where, "Required" if kind == "?" else fallback)
                   for where, (kind, fallback) in matches(r"\$\{" + name + r":([-?])([^}]*)\}", "compose.yaml")
                   if kind == "?" or fallback or name not in SETTING_DEFAULTS]
        if name in SETTING_DEFAULTS:
            constant, value = SETTING_DEFAULTS[name]
            reference = (defined("gateway/config.py", constant), str(value))
        else:
            reference = next((copy for copy in copies if copy[0].startswith("compose.yaml")), None)
        if reference is None:
            continue
        if reference[1] not in ("", "Required"):
            copies += matches(r"^" + name + r"=(.+)$", ".env.example")
        copies += matches(r"`" + name + r"` (?:defaults )?to `([^`]+)`", "docs/oauth-storage.md")
        same(f"Default of {name}", reference, *(copy for copy in copies if copy is not reference))
    same("Longest MCP_EXTRA_INSTRUCTIONS in characters", (defined("gateway/config.py", "MAX_INSTRUCTION_CHARS"), config.MAX_INSTRUCTION_CHARS),
         *((where, int(value)) for where, value in every(r"\| `MCP_EXTRA_INSTRUCTIONS` \| Empty \| Up to (\d+) characters", "README.md")))
    same("Smallest MCP_READ_MAX_CHARS above 0 in characters", (defined("gateway/config.py", "READ_MIN_CHARS"), config.READ_MIN_CHARS),
         *((where, int(value)) for where, value in every(r"\| `MCP_READ_MAX_CHARS` \| `\d+` \| .*at least `(\d+)`", "README.md")))


compose = json.load(sys.stdin)
for check in (check_file_limit, check_path_rules, check_observer_socket, check_deadlines, check_gateway_port, check_uid,
              check_state, check_vault, check_mirror_settings, check_couchdb, check_pairing, check_bundle, check_conflict_scan,
              check_settings):
    check()
if problems:
    print("\n".join(problems))
    sys.exit(1)
print(f"Checked {checked} copies of values shared by the gateway, sync scripts, Compose, CI and docs.")
