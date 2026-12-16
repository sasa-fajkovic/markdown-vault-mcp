import os
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import config

NAMES = ("MCP_AUTH_MODE", "VAULT_OWNER", "MCP_PUBLIC_URL", "OIDC_PROVIDER", "OIDC_ISSUER", "OIDC_ID", "OIDC_SECRET",
         "OIDC_SUBJECT", "MCP_OWNER_URL", "MCP_OWNER_TAILSCALE_LOGIN", "MCP_OWNER_SUBJECT", "MCP_EXTRA_INSTRUCTIONS",
         "MCP_HERMES_READ_FOLDER", "MCP_REJECTED_FOLDER_NAMES", "MCP_EDIT_RETENTION_DAYS", "MCP_EDIT_ARCHIVE_MAX_GB", "MCP_READ_MAX_CHARS",
         "OAUTH_CLIENT_IP_HEADER", "OAUTH_MIN_FREE_BYTES", "OAUTH_MIN_FREE_INODES")
LOCAL = {"MCP_PUBLIC_URL": "https://notes.example.test", "VAULT_OWNER": "owner"}
OIDC = {"MCP_PUBLIC_URL": "https://notes.example.test", "MCP_AUTH_MODE": "oidc", "OIDC_ISSUER": "https://id.example.test",
        "OIDC_ID": "fixture-id", "OIDC_SECRET": "fixture-secret", "OIDC_SUBJECT": "subject"}
APPROVAL = {"MCP_OWNER_URL": "https://owner.example.test/notes-owner", "MCP_OWNER_TAILSCALE_LOGIN": "you@example.org",
            "MCP_OWNER_SUBJECT": "owner"}
INFERRED_LOCAL = "MCP_AUTH_MODE=local, inferred because MCP_AUTH_MODE and OIDC_ID are empty"
INFERRED_OIDC = "MCP_AUTH_MODE=oidc, inferred because OIDC_ID is set and MCP_AUTH_MODE is empty"
PUBLIC = "Set MCP_PUBLIC_URL to the gateway's public HTTPS origin, such as https://notes.example.org"
ISSUER = ("Set OIDC_ISSUER to the identity provider's HTTPS issuer URL, such as https://id.example.org, "
          "or leave it empty for MCP_AUTH_MODE=local")
HEADER = ("Set OAUTH_CLIENT_IP_HEADER to the name of one HTTP header, in letters, digits and hyphens, "
          "or leave it empty")
OWNER_URL = ("Set MCP_OWNER_URL to a distinct private HTTPS origin with at most one path segment of letters, digits, "
             "hyphens and underscores, such as https://your-server.your-tailnet.ts.net:8445/notes-owner")
LOGIN = "Set MCP_OWNER_TAILSCALE_LOGIN to the owner's Tailscale login name, such as you@example.org"
CASES = (
    ({**LOCAL, "MCP_HERMES_READ_FOLDER": "Shared/Agent"}, []),
    ({**LOCAL, "MCP_HERMES_READ_FOLDER": "."},
     ["Set MCP_HERMES_READ_FOLDER to a visible folder path relative to the vault root"]),
    ({**OIDC, "MCP_HERMES_READ_FOLDER": "Shared"},
     ["Leave MCP_HERMES_READ_FOLDER empty unless MCP_AUTH_MODE=local"]),
    ({}, [f"Set VAULT_OWNER to the owner name, which cannot be blank, for {INFERRED_LOCAL}", PUBLIC]),
    (LOCAL, []),
    ({**LOCAL, "MCP_AUTH_MODE": "Local", "MCP_PUBLIC_URL": "http://notes.example.test", "OAUTH_CLIENT_IP_HEADER": "a b"},
     ["Set MCP_AUTH_MODE to local, oidc or migration, not 'Local'", PUBLIC, HEADER]),
    ({**LOCAL, "OIDC_SUBJECT": "other"},
     ["Set VAULT_OWNER to the existing OIDC_SUBJECT to preserve grants and operation policy"]),
    ({**LOCAL, "VAULT_OWNER": " ", "MCP_AUTH_MODE": "local"},
     ["Set VAULT_OWNER to the owner name, which cannot be blank, for MCP_AUTH_MODE=local"]),
    ({**LOCAL, "VAULT_OWNER": None, "OIDC_SUBJECT": " "},
     [f"Set OIDC_SUBJECT to the owner name, or leave it empty to use VAULT_OWNER, for {INFERRED_LOCAL}"]),
    ({**LOCAL, "OIDC_SUBJECT": " "},
     [f"Set OIDC_SUBJECT to the owner name, or leave it empty to use VAULT_OWNER, for {INFERRED_LOCAL}"]),
    ({**OIDC, "MCP_AUTH_MODE": "migration", "VAULT_OWNER": "subject", "OIDC_SUBJECT": " "},
     ["Set OIDC_SUBJECT to the owner's verified sub from the identity provider for MCP_AUTH_MODE=migration"]),
    ({**LOCAL, "MCP_PUBLIC_URL": None}, [PUBLIC]),
    ({**LOCAL, "MCP_PUBLIC_URL": "https://[fe80::1%25eth0]"}, [PUBLIC]),
    ({**LOCAL, "MCP_PUBLIC_URL": "https:///notes"}, [PUBLIC]),
    ({**LOCAL, **APPROVAL, "MCP_PUBLIC_URL": "https:///notes"}, [PUBLIC]),
    ({**LOCAL, **APPROVAL, "MCP_PUBLIC_URL": "https://[::1"}, [PUBLIC]),
    ({**LOCAL, "OIDC_ISSUER": "http://id.example.test"}, [ISSUER]),
    (OIDC, []),
    ({**OIDC, "OIDC_SUBJECT": None},
     ["Set OIDC_SUBJECT to the owner's verified sub from the identity provider for MCP_AUTH_MODE=oidc"]),
    ({**OIDC, "MCP_AUTH_MODE": None, "OIDC_ISSUER": None}, [f"Set OIDC_ISSUER for {INFERRED_OIDC}"]),
    ({**OIDC, "MCP_AUTH_MODE": "migration", "VAULT_OWNER": "subject", "OIDC_SECRET": ""},
     ["Set OIDC_SECRET for MCP_AUTH_MODE=migration"]),
    ({**OIDC, "OIDC_PROVIDER": ""}, ["Set OIDC_PROVIDER to discovery or nextcloud, not ''"]),
    ({**OIDC, "OIDC_ISSUER": "http://id.example.test"}, [ISSUER]),
    ({**OIDC, **APPROVAL}, ["Leave MCP_OWNER_URL, MCP_OWNER_TAILSCALE_LOGIN and MCP_OWNER_SUBJECT empty for "
                            "MCP_AUTH_MODE=oidc, because private approval needs MCP_AUTH_MODE=local"]),
    ({**LOCAL, **APPROVAL}, []),
    ({**LOCAL, **APPROVAL, "MCP_OWNER_URL": "https://NOTES.example.test.:8445/notes-owner"},
     ["Set MCP_OWNER_URL to a distinct private HTTPS origin on a hostname other than MCP_PUBLIC_URL's"]),
    ({**LOCAL, **APPROVAL, "MCP_OWNER_URL": "https://[::1/notes-owner"}, [OWNER_URL]),
    ({**LOCAL, "MCP_OWNER_SUBJECT": "owner"}, [f"{OWNER_URL}\n{LOGIN}"]),
    ({**LOCAL, "MCP_PUBLIC_URL": "http://notes.example.test", "MCP_OWNER_SUBJECT": "owner"}, [PUBLIC, f"{OWNER_URL}\n{LOGIN}"]),
    ({**APPROVAL, "MCP_PUBLIC_URL": None, "MCP_OWNER_URL": "http://owner.example.test", "MCP_OWNER_SUBJECT": "other"},
     [f"Set VAULT_OWNER to the owner name, which cannot be blank, for {INFERRED_LOCAL}", PUBLIC, OWNER_URL]),
    ({**LOCAL, **APPROVAL, "MCP_OWNER_SUBJECT": "other"},
     ["Set MCP_OWNER_SUBJECT to the gateway owner from VAULT_OWNER, 'owner'"]),
    ({**LOCAL, **APPROVAL, "VAULT_OWNER": None, "OIDC_SUBJECT": "owner", "MCP_OWNER_SUBJECT": "other"},
     ["Set MCP_OWNER_SUBJECT to the gateway owner from OIDC_SUBJECT, 'owner'"]),
    ({**LOCAL, "MCP_EXTRA_INSTRUCTIONS": "a\nb", "MCP_REJECTED_FOLDER_NAMES": "a/b", "MCP_EDIT_RETENTION_DAYS": "-1",
      "MCP_EDIT_ARCHIVE_MAX_GB": "1.5", "MCP_READ_MAX_CHARS": "999",
      "OAUTH_MIN_FREE_BYTES": "", "OAUTH_MIN_FREE_INODES": "-1"},
     ["Set MCP_EXTRA_INSTRUCTIONS to at most 2000 characters of plain text on one line",
      "Set MCP_REJECTED_FOLDER_NAMES to comma-separated visible folder names, not paths",
      "Set MCP_EDIT_RETENTION_DAYS to a whole number of days to keep edit archives, 0 to keep them forever, "
      "or leave it empty for the default 30\n"
      "Set MCP_EDIT_ARCHIVE_MAX_GB to a whole number of gigabytes for all edit archives, 0 for no cap, "
      "or leave it empty for the default 10",
      "Set MCP_READ_MAX_CHARS to a whole number of characters one read may return, at least 1000, 0 for no cap, "
      "or leave it empty for the default 100000",
      "Set OAUTH_MIN_FREE_BYTES to a whole number of bytes, 0 or more, such as the default 134217728\n"
      "Set OAUTH_MIN_FREE_INODES to a whole number of inodes, 0 or more, such as the default 1024"]),
    ({**LOCAL, "MCP_REJECTED_FOLDER_NAMES": "Inbox, " + "x" * 4089, "MCP_EDIT_ARCHIVE_MAX_GB": "1" * 4301,
      "MCP_READ_MAX_CHARS": "0" * 4301},
     ["Set MCP_REJECTED_FOLDER_NAMES to folder names of at most 4088 bytes each in UTF-8",
      "Set MCP_EDIT_ARCHIVE_MAX_GB to a whole number of gigabytes for all edit archives, 0 for no cap, "
      "or leave it empty for the default 10",
      "Set MCP_READ_MAX_CHARS to a whole number of characters one read may return, at least 1000, 0 for no cap, "
      "or leave it empty for the default 100000"]),
)


@contextmanager
def environment(values):
    with patch.dict(os.environ):
        for name in NAMES:
            os.environ.pop(name, None)
        os.environ.update({name: value for name, value in values.items() if value is not None})
        yield


def raised(call, *args):
    try:
        call(*args)
    except ValueError as error:
        return str(error)
    raise AssertionError(f"{call.__name__} accepted the configuration")


def test_cases():
    for values, expected in CASES:
        with environment(values):
            assert config.survey()[1] == expected, (values, config.survey()[1])
            if expected:
                assert raised(config.load) == "\n".join(expected), values
            else:
                config.load()


def test_names():
    seen = set()
    read = config.read

    def recorded(name, default=""):
        seen.add(name)
        return read(name, default)

    with patch.object(config, "read", side_effect=recorded):
        for values in (OIDC, {**LOCAL, **APPROVAL}):
            with environment(values):
                config.survey()
    assert seen == set(NAMES), seen ^ set(NAMES)


def test_values():
    with environment(LOCAL):
        assert config.load() == config.Settings("local", "owner", "https://notes.example.test", "", None, None, None)
        assert config.oauth_free_space() == (128 * 1024 * 1024, 1024)
        assert config.edit_archive_limits() == (30, 10)
        assert config.read_limit() == 100_000
        assert (config.client_ip_header(), config.extra_instructions(), config.rejected_folders()) == ("", "", [])
        assert config.private_owner("https://notes.example.test", ["owner"]) == ("", "", "")
    with environment({"MCP_READ_MAX_CHARS": "9" * 4300, "MCP_REJECTED_FOLDER_NAMES": "x" * 4088}):
        assert (config.read_limit(), config.rejected_folders()) == (int("9" * 4300), ["x" * 4088])
    with environment({**OIDC, "MCP_PUBLIC_URL": "https://notes.example.test/", "OIDC_ISSUER": "https://id.example.test/"}):
        assert config.load() == config.Settings("oidc", "subject", "https://notes.example.test", "https://id.example.test",
                                                "discovery", "fixture-id", "fixture-secret")
    with environment({**LOCAL, **APPROVAL, "MCP_OWNER_URL": "https://owner.example.test/notes-owner/"}):
        assert config.private_owner("https://notes.example.test", ["owner"]) == (
            "https://owner.example.test/notes-owner", "you@example.org", "owner")
    for value, expected in ((" 5 ", 5), ("+5", 5), ("1_000", 1000), ("0", 0), ("-0", 0), ("٣", 3)):
        with environment({"OAUTH_MIN_FREE_BYTES": value}):
            assert config.oauth_free_space() == (expected, 1024), value
    for value in ("", "-1", "abc", "1.5", "1e3"):
        with environment({"OAUTH_MIN_FREE_INODES": value}):
            assert raised(config.oauth_free_space) == (
                "Set OAUTH_MIN_FREE_INODES to a whole number of inodes, 0 or more, such as the default 1024"), value
    with environment({"OAUTH_CLIENT_IP_HEADER": "  X-Real-IP  "}):
        assert config.client_ip_header() == "X-Real-IP"
    for value in ("X Real IP", "X-Real-IP:", "X_Real_IP"):
        with environment({"OAUTH_CLIENT_IP_HEADER": value}):
            assert raised(config.client_ip_header) == HEADER, value


def test_identity():
    with environment({**LOCAL, "MCP_PUBLIC_URL": "http://notes.example.test", "OAUTH_MIN_FREE_BYTES": "-1"}):
        assert config.identity() == ("local", "owner")
    with environment({"MCP_AUTH_MODE": "none", "MCP_PUBLIC_URL": "http://notes.example.test"}):
        assert raised(config.identity) == f"Set MCP_AUTH_MODE to local, oidc or migration, not 'none'\n{PUBLIC}"
    with environment({**OIDC, "OIDC_SUBJECT": " ", "OIDC_ID": None}):
        assert raised(config.identity) == (
            "Set OIDC_SUBJECT to the owner's verified sub from the identity provider for MCP_AUTH_MODE=oidc\n"
            "Set OIDC_ID for MCP_AUTH_MODE=oidc")


def test_startup():
    expected = ["Set MCP_AUTH_MODE to local, oidc or migration, not 'none'", PUBLIC, HEADER,
                "Set OAUTH_MIN_FREE_BYTES to a whole number of bytes, 0 or more, such as the default 134217728"]
    with tempfile.TemporaryDirectory() as home:
        auth = Path(home) / "auth"
        values = {"MCP_AUTH_MODE": "none", "MCP_PUBLIC_URL": "http://notes.example.test",
                  "OAUTH_CLIENT_IP_HEADER": "a b", "OAUTH_MIN_FREE_BYTES": "-1"}
        variables = {"PATH": os.environ["PATH"], "HOME": home, "FASTMCP_HOME": str(auth), **values}
        result = subprocess.run([sys.executable, "server.py"], cwd=Path(config.__file__).parent, env=variables,
                                capture_output=True, text=True, timeout=120)
        assert result.returncode == 1, (result.returncode, result.stderr)
        assert result.stderr.endswith("ValueError: " + "\n".join(expected) + "\n"), result.stderr
        assert not auth.exists()
