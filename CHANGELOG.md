# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- A CI workflow that builds the gateway and runs the merge checks on every pull request, including the private Tailscale approval path, together with static checks and a check that the LiveSync bundle matches its pinned hash.
- A security policy for private vulnerability reports, and a contributing guide.

### Changed

- Dependabot also updates the GitHub Actions used by CI. It no longer proposes Python minor or major upgrades of the gateway base image, or LiveSync CLI image updates; these are made by hand.

[Unreleased]: https://github.com/sasa-fajkovic/markdown-vault-mcp/commits/main
