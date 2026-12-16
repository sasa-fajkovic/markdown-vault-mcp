"""Reads the gateway settings from the environment and refuses each unusable value with a message naming its variable."""
import os
import re
import unicodedata
from typing import NamedTuple
from urllib.parse import urlsplit

AUTH_MODES = ("local", "oidc", "migration")
OIDC_PROVIDERS = ("discovery", "nextcloud")
OIDC_CLIENT = ("OIDC_ISSUER", "OIDC_ID", "OIDC_SECRET")
PRIVATE_OWNER = ("MCP_OWNER_URL", "MCP_OWNER_TAILSCALE_LOGIN", "MCP_OWNER_SUBJECT")
MAX_INSTRUCTION_CHARS = 2000
EDIT_RETENTION_DAYS = 30
EDIT_ARCHIVE_MAX_GB = 10
READ_MAX_CHARS = 100_000
READ_MIN_CHARS = 1000
OAUTH_MIN_FREE_BYTES = 128 * 1024 * 1024
OAUTH_MIN_FREE_INODES = 1024


class Settings(NamedTuple):
    auth_mode: str | None
    owner: str | None
    public_url: str | None
    issuer: str | None
    oidc_provider: str | None
    oidc_id: str | None
    oidc_secret: str | None


def read(name, default=""):
    return os.environ.get(name, default)


def attempt(problems, reader, *args):
    try:
        return reader(*args)
    except ValueError as error:
        problems.append(str(error))
        return None


def stop(problems):
    if problems:
        raise ValueError("\n".join(problems))


def auth_mode():
    mode = read("MCP_AUTH_MODE") or ("oidc" if read("OIDC_ID") else "local")
    if mode not in AUTH_MODES:
        raise ValueError(f"Set MCP_AUTH_MODE to local, oidc or migration, not {mode!r}")
    return mode


def mode_name(mode):
    if read("MCP_AUTH_MODE"):
        return f"MCP_AUTH_MODE={mode}"
    if mode == "oidc":
        return "MCP_AUTH_MODE=oidc, inferred because OIDC_ID is set and MCP_AUTH_MODE is empty"
    return "MCP_AUTH_MODE=local, inferred because MCP_AUTH_MODE and OIDC_ID are empty"


def owner(mode):
    subject, local_owner = read("OIDC_SUBJECT"), read("VAULT_OWNER")
    if mode in {"migration", "local"} and subject.strip() and local_owner and subject != local_owner:
        raise ValueError("Set VAULT_OWNER to the existing OIDC_SUBJECT to preserve grants and operation policy")
    name = (subject or local_owner) if mode == "local" else subject
    if not name or not name.strip():
        if mode == "local" and subject:
            raise ValueError(f"Set OIDC_SUBJECT to the owner name, or leave it empty to use VAULT_OWNER, for {mode_name(mode)}")
        if mode == "local":
            raise ValueError(f"Set VAULT_OWNER to the owner name, which cannot be blank, for {mode_name(mode)}")
        raise ValueError(f"Set OIDC_SUBJECT to the owner's verified sub from the identity provider for {mode_name(mode)}")
    return name


def hostname(url):
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def http_url(url):
    from pydantic import AnyHttpUrl
    try:
        AnyHttpUrl(url)
    except ValueError:
        return False
    return True


def public_url():
    url = read("MCP_PUBLIC_URL").rstrip("/")
    if not url.startswith("https://") or not hostname(url) or not http_url(url):
        raise ValueError("Set MCP_PUBLIC_URL to the gateway's public HTTPS origin, such as https://notes.example.org")
    return url


def issuer():
    url = read("OIDC_ISSUER").rstrip("/")
    if url and not url.startswith("https://"):
        raise ValueError("Set OIDC_ISSUER to the identity provider's HTTPS issuer URL, such as https://id.example.org, "
                         "or leave it empty for MCP_AUTH_MODE=local")
    return url


def oidc_client(mode):
    missing = [name for name in OIDC_CLIENT if not read(name)]
    if missing:
        raise ValueError(f"Set {', '.join(missing)} for {mode_name(mode)}")
    return read("OIDC_ID"), read("OIDC_SECRET")


def oidc_provider():
    provider = read("OIDC_PROVIDER", "discovery")
    if provider not in OIDC_PROVIDERS:
        raise ValueError(f"Set OIDC_PROVIDER to discovery or nextcloud, not {provider!r}")
    return provider


def no_private_owner(mode):
    if any(read(name) for name in PRIVATE_OWNER):
        raise ValueError(f"Leave MCP_OWNER_URL, MCP_OWNER_TAILSCALE_LOGIN and MCP_OWNER_SUBJECT empty for {mode_name(mode)}, "
                         "because private approval needs MCP_AUTH_MODE=local")


def private_owner(origin, subjects):
    url = read("MCP_OWNER_URL").rstrip("/")
    login, subject = read("MCP_OWNER_TAILSCALE_LOGIN"), read("MCP_OWNER_SUBJECT")
    if not (url or login or subject):
        return url, login, subject
    try:
        parts = urlsplit(url)
    except ValueError:
        parts = urlsplit("")
    problems = []
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None
            or not re.fullmatch(r"(?:/[a-zA-Z0-9_-]+)?", parts.path) or parts.query or parts.fragment):
        problems.append("Set MCP_OWNER_URL to a distinct private HTTPS origin with at most one path segment of letters, "
                        "digits, hyphens and underscores, such as https://your-server.your-tailnet.ts.net:8445/notes-owner")
    elif parts.hostname.rstrip(".") == (hostname(origin) or "").rstrip("."):
        problems.append("Set MCP_OWNER_URL to a distinct private HTTPS origin on a hostname other than MCP_PUBLIC_URL's")
    if not login:
        problems.append("Set MCP_OWNER_TAILSCALE_LOGIN to the owner's Tailscale login name, such as you@example.org")
    if subjects is not None and subject not in subjects:
        source = "OIDC_SUBJECT" if read("OIDC_SUBJECT") else "VAULT_OWNER"
        problems.append(f"Set MCP_OWNER_SUBJECT to the gateway owner from {source}, {' or '.join(map(repr, sorted(subjects)))}")
    stop(problems)
    return url, login, subject


def client_ip_header():
    header = read("OAUTH_CLIENT_IP_HEADER").strip()
    if header and not re.fullmatch(r"[A-Za-z0-9-]+", header):
        raise ValueError("Set OAUTH_CLIENT_IP_HEADER to the name of one HTTP header, in letters, digits and hyphens, "
                         "or leave it empty")
    return header


def extra_instructions():
    text = read("MCP_EXTRA_INSTRUCTIONS").strip()
    if len(text) > MAX_INSTRUCTION_CHARS or any(unicodedata.category(c) in {"Cc", "Cf", "Zl", "Zp"} for c in text):
        raise ValueError(f"Set MCP_EXTRA_INSTRUCTIONS to at most {MAX_INSTRUCTION_CHARS} characters of plain text on one line")
    return text


def hermes_folder(mode):
    import files

    value = read("MCP_HERMES_READ_FOLDER")
    if not value:
        return ()
    if mode and mode != "local":
        raise ValueError("Leave MCP_HERMES_READ_FOLDER empty unless MCP_AUTH_MODE=local")
    try:
        return tuple(files.path_parts(value))
    except ValueError:
        raise ValueError("Set MCP_HERMES_READ_FOLDER to a visible folder path relative to the vault root") from None


def rejected_folders():
    import files

    names = {}
    for entry in read("MCP_REJECTED_FOLDER_NAMES").split(","):
        name = unicodedata.normalize("NFC", entry.strip())
        if not name:
            continue
        if len(name.encode(errors="surrogatepass")) > files.MAX_PATH_BYTES:
            raise ValueError(f"Set MCP_REJECTED_FOLDER_NAMES to folder names of at most {files.MAX_PATH_BYTES} bytes "
                             "each in UTF-8")
        try:
            single = len(files.path_parts(name)) == 1
        except ValueError:
            single = False
        if not single:
            raise ValueError("Set MCP_REJECTED_FOLDER_NAMES to comma-separated visible folder names, not paths")
        names.setdefault(files.folder_key(name), name)
    return list(names.values())


def whole_number(name, default, meaning):
    value = read(name).strip()
    if not value:
        return default
    try:
        if value.isascii() and value.isdigit():
            return int(value)
    except ValueError:
        pass
    raise ValueError(f"Set {name} to a whole number of {meaning}, or leave it empty for the default {default}")


def edit_archive_limits():
    problems = []
    limits = (attempt(problems, whole_number, "MCP_EDIT_RETENTION_DAYS", EDIT_RETENTION_DAYS,
                      "days to keep edit archives, 0 to keep them forever"),
              attempt(problems, whole_number, "MCP_EDIT_ARCHIVE_MAX_GB", EDIT_ARCHIVE_MAX_GB,
                      "gigabytes for all edit archives, 0 for no cap"))
    stop(problems)
    return limits


def read_limit():
    meaning = f"characters one read may return, at least {READ_MIN_CHARS}, 0 for no cap"
    value = whole_number("MCP_READ_MAX_CHARS", READ_MAX_CHARS, meaning)
    if 0 < value < READ_MIN_CHARS:
        raise ValueError(f"Set MCP_READ_MAX_CHARS to a whole number of {meaning}, or leave it empty for the default "
                         f"{READ_MAX_CHARS}")
    return value


def reserve(name, default, unit):
    try:
        value = int(read(name, str(default)))
    except ValueError:
        value = -1
    if value < 0:
        raise ValueError(f"Set {name} to a whole number of {unit}, 0 or more, such as the default {default}")
    return value


def oauth_free_space():
    problems = []
    reserves = (attempt(problems, reserve, "OAUTH_MIN_FREE_BYTES", OAUTH_MIN_FREE_BYTES, "bytes"),
                attempt(problems, reserve, "OAUTH_MIN_FREE_INODES", OAUTH_MIN_FREE_INODES, "inodes"))
    stop(problems)
    return reserves


def survey():
    problems = []
    mode = attempt(problems, auth_mode)
    name = attempt(problems, owner, mode) if mode else None
    public = attempt(problems, public_url)
    issuer_url = attempt(problems, issuer)
    provider = client = None
    if mode in ("oidc", "migration"):
        client = attempt(problems, oidc_client, mode)
        provider = attempt(problems, oidc_provider)
        attempt(problems, no_private_owner, mode)
    elif mode == "local":
        attempt(problems, private_owner, public, [name] if name else None)
    attempt(problems, hermes_folder, mode)
    for reader in (client_ip_header, extra_instructions, rejected_folders, edit_archive_limits, read_limit,
                   oauth_free_space):
        attempt(problems, reader)
    oidc_id, oidc_secret = client or (None, None)
    return Settings(mode, name, public, issuer_url, provider, oidc_id, oidc_secret), problems


def load():
    settings, problems = survey()
    stop(problems)
    return settings


def identity():
    settings, problems = survey()
    if settings.owner is None:
        stop(problems)
    return settings.auth_mode, settings.owner
