# Contributing

## Pull requests

Every change lands on `main` through a pull request. Pull requests are squash-merged, so `main` stays linear and each pull request becomes one commit. Write the title as that commit's subject: an imperative sentence stating the outcome. Explain why in the description.

CI runs on every pull request. The `ci` check must pass before merging.

## Run the checks locally

Run the [gateway merge checks](docs/deployment.md#gateway-merge-checks) before opening a pull request that changes `gateway/`, `tests/` or the gateway dependencies. For changes to sync, file operations or permissions, also run the [disposable smoke check](README.md#test-an-installation).

## Manual upgrades

Dependabot does not propose these upgrades. Make each one by hand, in a single pull request:

- **Python minor or major version.** Change the base image in `gateway/Dockerfile` and regenerate `gateway/requirements.txt` for the new interpreter with the [lock refresh procedure](docs/deployment.md#update-dependencies). The procedure names Python 3.15; replace it with the new version, including the `--python` flag.
- **LiveSync CLI.** Change the `x-sync` image in `compose.yaml` and the bundle SHA-256 in both `sync/observer.cjs` and `sync/provision.cjs`. Review their private API calls against the new bundle. CI fails when the image and the two hashes disagree.

## Keep private details out

Issues, pull requests, commits and CI logs are public. Do not include real hostnames, tailnet names, IP addresses, email addresses, tokens, passwords, setup URIs or note content. Use placeholders such as `notes.example.org`. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
