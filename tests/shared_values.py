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

problems = []
checked = 0


def text(path):
    return (ROOT / path).read_text(encoding="utf-8")


def every(pattern, path):
    matches = re.findall(pattern, text(path), re.MULTILINE)
    if not matches:
        problems.append(f"{path} no longer matches {pattern!r}. Update tests/shared_values.py to the new form.")
    return matches


def one(pattern, path):
    matches = every(pattern, path)
    return matches[0] if matches else None


def parent(path):
    return str(PurePosixPath(path).parent) if path else None


def same(what, expected, *copies):
    global checked
    for where, value in copies:
        checked += 1
        if value != expected:
            problems.append(f"{what}: {where} has {value!r}, but the reference copy has {expected!r}.")


def service(name):
    return compose["services"][name]


def mounts(name, source=None, kind=None):
    return [volume["target"] for volume in service(name).get("volumes", [])
            if (source is None or volume.get("source") == source) and (kind is None or volume["type"] == kind)]


def option(name, flag):
    command = service(name)["command"]
    return command[command.index(flag) + 1] if flag in command else None


def joined(name, key):
    value = service(name)[key]
    return " ".join(value["test"] if key == "healthcheck" else value)


def check_file_limit():
    factors = one(r"const LIMIT = ([\d *]+);", "sync/observer.cjs") or "0"
    same("Per-file limit in bytes", files.LIMIT, ("sync/observer.cjs LIMIT", math.prod(int(f) for f in factors.split("*"))))
    mebibytes = files.LIMIT // 2 ** 20
    for path in ("gateway/files.py", "gateway/log_entries.py", "gateway/server.py", "sync/observer.cjs"):
        same("Per-file limit in MiB", mebibytes, *((path, int(value)) for value in every(r"(?:exceeds|at most) (\d+) MiB", path)))
    same("Per-file limit in MiB", mebibytes, *(("README.md", int(value)) for value in every(r"per-file limit is (\d+) MiB", "README.md")))


def check_path_rules():
    global checked
    rules = json.loads(text("tests/path_rules.json"))
    for path, accepted in [(path, True) for path in rules["accepted"]] + [(path, False) for path in rules["rejected"]]:
        checked += 1
        try:
            files.path_parts(path)
            refused = False
        except ValueError:
            refused = True
        if refused == accepted:
            problems.append(f"Path rule: gateway/files.py path_parts {'refuses' if refused else 'accepts'} {path!r}, "
                            f"which tests/path_rules.json {'accepts' if accepted else 'rejects'}.")
    same("Observer path length limit in bytes", str(rules["observer_max_path_bytes"]),
         ("sync/observer.cjs visible", one(r"Buffer\.byteLength\(path\) <= (\d+)", "sync/observer.cjs")))


def check_observer_socket():
    socket = vaults.socket_path()
    same("Observer socket", socket, ("sync/observer.cjs SOCKET", one(r'const SOCKET = "([^"]+)";', "sync/observer.cjs")))
    for name in ("gateway", "observer", "observer-socket-init"):
        same("Observer socket folder", [parent(socket)], (f"compose.yaml {name} observer-socket mount", mounts(name, "observer-socket")))
    same("Observer socket folder", parent(socket), *(("compose.yaml observer-socket-init entrypoint", path)
                                                    for path in re.findall(r"/run/[\w./-]+", joined("observer-socket-init", "entrypoint"))))


def check_deadlines():
    global checked
    deadlines = json.loads(one(r"const DEADLINES = (\{[^}]*\});", "sync/observer.cjs") or "{}")
    observer_default = int(one(r"DEADLINES\[route\] \?\? (\d+)", "sync/observer.cjs") or 0)
    gateway_default = int(one(r"TIMEOUTS\.get\(endpoint, (\d+)\)", "gateway/conflicts.py") or 0)
    same("Routes with their own deadline", sorted(conflicts.TIMEOUTS), ("sync/observer.cjs DEADLINES", sorted(deadlines)))
    for route, seconds, milliseconds in [(route, seconds, deadlines.get(route)) for route, seconds in conflicts.TIMEOUTS.items()] + [
            ("other routes", gateway_default, observer_default)]:
        checked += 1
        if milliseconds is None or seconds * 1000 <= milliseconds:
            problems.append(f"Deadline for {route}: the gateway waits {seconds} s in gateway/conflicts.py, which must be "
                            f"longer than the observer's {milliseconds} ms in sync/observer.cjs.")


def check_gateway_port():
    port = int(one(r"port=(\d+)", "gateway/server.py") or 0)
    same("Gateway port", port, *(("compose.yaml gateway ports target", entry["target"]) for entry in service("gateway")["ports"]),
         *(("compose.yaml gateway healthcheck", int(value)) for value in re.findall(r"'127\.0\.0\.1', (\d+)", joined("gateway", "healthcheck"))))


def check_uid():
    user = one(r"^USER (\d+:\d+)$", "gateway/Dockerfile")
    same("Vault UID:GID", user, ("gateway/Dockerfile chown", one(r"chown (\d+:\d+) /state", "gateway/Dockerfile")),
         ("compose.yaml mirror user", service("mirror")["user"]), ("compose.yaml observer user", service("observer")["user"]),
         *(("compose.yaml observer-socket-init chown", owner)
           for owner in re.findall(r"chown (\d+:\d+)", joined("observer-socket-init", "entrypoint"))),
         *(("sync/provision.cjs chownSync", f"{owner}:{group}") for owner, group in every(r"chownSync\(\w+, (\d+), (\d+)\)", "sync/provision.cjs")),
         *(("README.md install", f"{owner}:{group}") for owner, group in every(r"-o (\d+) -g (\d+)", "README.md")),
         *((".github/workflows/ci.yml bundle check", owner) for owner in every(r"--user (\d+:\d+)", ".github/workflows/ci.yml")))
    for path in ("gateway/files.py", "README.md", "docs/deployment.md"):
        same("Vault UID", user.split(":")[0] if user else None, *((path, value) for value in every(r"UID (\d+)", path)))


def check_state():
    state = one(r"\bHOME=(/\S+)", "gateway/Dockerfile")
    auth = one(r"FASTMCP_HOME=(/\S+)", "gateway/Dockerfile")
    socket = one(r'OWNER_SOCKET = Path\("([^"]+)"\)', "gateway/private_owner.py")
    same("Gateway state folder", state, ("compose.yaml gateway-state mount", (mounts("gateway", "gateway-state") or [None])[0]),
         ("gateway/Dockerfile mkdir", one(r"mkdir -p (/\S+)", "gateway/Dockerfile")),
         ("gateway/Dockerfile FASTMCP_HOME parent", parent(auth)),
         ("gateway/private_owner.py OWNER_SOCKET parent", parent(socket)),
         ("gateway/policy.py DATABASE_PATH parent", parent(one(r'DATABASE_PATH = Path\("([^"]+)"\)', "gateway/policy.py"))),
         ("README.md state_dir", one(r'\.Destination "(/[^"]+)"', "README.md")))
    served = one(r"unix:\$state_dir/([\w.-]+)", "README.md")
    same("Owner socket", socket, ("README.md tailscale serve", f"{state}/{served}"),
         ("docs/request-flows.md", one(r"`(/\S+owner\.sock)`", "docs/request-flows.md")))
    same("OAuth home", auth, *(("docs/oauth-storage.md", parent(path)) for path in every(r"`(/state/\S+?)`", "docs/oauth-storage.md")))


def check_vault():
    vault = str(vaults.root())
    same("Vault mount", [vault], ("compose.yaml gateway bind mounts", mounts("gateway", kind="bind")),
         ("compose.yaml mirror bind mounts", mounts("mirror", kind="bind")))
    same("Vault mount", vault, ("compose.yaml mirror --vault", option("mirror", "--vault")))


def check_mirror_settings():
    settings = one(r'readFileSync\("(/[^"]+settings\.json)"', "sync/observer.cjs")
    folder = one(r'const folder = "(/[^"]+)";', "sync/provision.cjs")
    name = one(r'join\(folder, "([^"]+)"\)', "sync/provision.cjs")
    same("Mirror settings file", settings, ("compose.yaml mirror --settings", option("mirror", "--settings")),
         ("sync/provision.cjs", f"{folder}/{name}"))
    for service_name in ("mirror", "observer", "provision"):
        same("Mirror settings folder", [parent(settings)], (f"compose.yaml {service_name} mirror-data mount", mounts(service_name, "mirror-data")))


def check_couchdb():
    url = one(r'const local = "([^"]+)";', "sync/provision.cjs")
    same("Mirror CouchDB URL", url, ("sync/observer.cjs", one(r'couchDB_URI !== "([^"]+)"', "sync/observer.cjs")))
    parts = urlsplit(url or "")
    if parts.hostname not in compose["services"]:
        problems.append(f"Mirror CouchDB URL: {url!r} names no service in compose.yaml.")
    same("CouchDB port", parts.port, *(("compose.yaml couchdb ports target", entry["target"]) for entry in service("couchdb")["ports"]),
         *(("compose.yaml couchdb healthcheck", int(value)) for value in re.findall(r"localhost:(\d+)", joined("couchdb", "healthcheck"))))


def check_pairing():
    same("Pairing folder", [one(r'const dir = "(/[^"]+)";', "sync/provision.cjs")],
         ("compose.yaml provision bind mounts", [target for target in mounts("provision", kind="bind") if target != "/setup.cjs"]))


def check_bundle():
    observer, provision = "sync/observer.cjs", "sync/provision.cjs"
    bundle = one(r'const file = "(/[^"]+)";', observer)
    same("LiveSync bundle", bundle, (provision, one(r'const file = "(/[^"]+)";', provision)),
         *((".github/workflows/ci.yml", path) for path in every(r'readFileSync\("(/[^"]+)"', ".github/workflows/ci.yml")))
    same("LiveSync bundle folder", parent(bundle), *((path, folder) for path in (observer, provision)
                                                      for folder in every(r'_nodeModulePaths\("(/[^"]+)"\)', path)))
    same("LiveSync bundle SHA-256", one(r'"([0-9a-f]{64})"', observer), (provision, one(r'"([0-9a-f]{64})"', provision)))
    same("LiveSync image", service("observer")["image"], ("compose.yaml provision image", service("provision")["image"]),
         ("compose.yaml mirror image", service("mirror")["image"]))


def check_settings():
    read = set(re.findall(r'"((?:MCP|OIDC|OAUTH|VAULT)_[A-Z_]+)"', text("gateway/config.py")))
    interpolated = set(re.findall(r"\$\{([A-Z_]+)", text("compose.yaml")))
    example = set(re.findall(r"^([A-Z_]+)=", text(".env.example"), re.MULTILINE))
    section = text("README.md").split("\n## Settings\n", 1)[-1].split("\n## ", 1)[0]
    documented = {}
    for row in section.splitlines():
        cells = row.split(" | ")
        if row.startswith("| `") and len(cells) > 2:
            names, defaults = re.findall(r"`([A-Z_]+)`", cells[0]), re.findall(r"`([^`]+)`", cells[1])
            documented.update(zip(names, defaults if len(defaults) == len(names) else [None] * len(names)))
    for name in sorted(read - set(service("gateway")["environment"])):
        problems.append(f"Setting {name} is read in gateway/config.py but compose.yaml does not pass it to the gateway.")
    for name in sorted((read | interpolated | example) - set(documented)):
        problems.append(f"Setting {name} is missing from the README Settings table.")
    for name in sorted(set(documented) - read - interpolated):
        problems.append(f"Setting {name} is in the README Settings table, but neither gateway/config.py nor compose.yaml reads it.")
    defaults = {"OAUTH_MIN_FREE_BYTES": config.OAUTH_MIN_FREE_BYTES, "OAUTH_MIN_FREE_INODES": config.OAUTH_MIN_FREE_INODES,
                "MCP_EDIT_RETENTION_DAYS": config.EDIT_RETENTION_DAYS, "MCP_EDIT_ARCHIVE_MAX_GB": config.EDIT_ARCHIVE_MAX_GB,
                "OIDC_PROVIDER": config.OIDC_PROVIDERS[0]}
    for name, value in defaults.items():
        copies = [("README.md Settings", documented.get(name))]
        copies += [("compose.yaml", fallback) for fallback in re.findall(r"\$\{" + name + r":-([^}]+)\}", text("compose.yaml"))]
        copies += [(".env.example", listed) for listed in re.findall(r"^" + name + r"=(.+)$", text(".env.example"), re.MULTILINE)]
        copies += [("docs/oauth-storage.md", stated) for stated in re.findall(r"`" + name + r"` (?:defaults )?to `([^`]+)`", text("docs/oauth-storage.md"))]
        same(f"Default of {name}", str(value), *copies)


compose = json.load(sys.stdin)
for check in (check_file_limit, check_path_rules, check_observer_socket, check_deadlines, check_gateway_port, check_uid,
              check_state, check_vault, check_mirror_settings, check_couchdb, check_pairing, check_bundle, check_settings):
    check()
if problems:
    print("\n".join(problems))
    sys.exit(1)
print(f"Checked {checked} copies of values shared by the gateway, sync scripts, Compose, CI and docs.")
