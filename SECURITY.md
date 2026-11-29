# Security policy

## Report a vulnerability

Report vulnerabilities privately on GitHub: open the repository's **Security** tab and select **Report a vulnerability**. Do not open a public issue, discussion or pull request for a suspected vulnerability.

Include:

- the affected component and the commit you tested
- the sign-in mode (`local`, `oidc` or `migration`) and whether private Tailscale approval is configured
- steps to reproduce, using synthetic notes and credentials
- what an attacker can do, and what they need first

Do not post real hostnames, tailnet names, IP addresses, tokens, passwords, setup URIs, pairing files or note content in public issues, discussions or pull requests. Use placeholders such as `notes.example.org` instead. Leave secrets out of private reports too; a description of where a value appears is enough.

## Supported versions

Only the latest commit on `main` is supported. Fixes land on `main`; there are no release branches.

## Scope

- the MCP gateway in `gateway/`
- the LiveSync conflict observer and provisioner in `sync/`
- the Compose deployment in `compose.yaml`, including its isolation and hardening settings
- the vault history capture script in `history/capture.sh`

Report vulnerabilities in CouchDB, Self-hosted LiveSync, FastMCP, Tailscale or Obsidian to those projects, unless the way this repository configures or calls them causes the problem. Your own reverse proxy, tunnel, DNS and host configuration are out of scope.
