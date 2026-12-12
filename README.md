# truenas-remote-mcp

A **remote MCP server for TrueNAS SCALE** that cloud assistants such as claude.ai custom connectors, scheduled Claude routines and Claude Code can reach safely over the internet.

Most TrueNAS MCP servers run locally over stdio. This one is designed to sit on the public internet behind OAuth 2.1:
- you sign in with a **passkey**
- refresh tokens rotate, and you can revoke any login
- it runs in a locked-down container with a TrueNAS API key that can only read what it needs

> **Status: design stage.** Nothing is released yet. The contract is [docs/design.md](docs/design.md), and current state is in [docs/status.md](docs/status.md).

## What v1 does (read-only)
- **Alerts:** every current TrueNAS alert, with its level explained (INFO … EMERGENCY, ranked 1–7).
- **App updates:** installed apps with a new catalog version or a newer container image.
- **Change feed:** `get_changes(cursor)` returns only what is new or resolved since the last call, so a scheduled assistant messages you only when something changed.

There are no write, shell, start/stop or upgrade tools in v1. Read-write tools may come later, each with its own narrower credential.

## How it's reached
`MCP client → Cloudflare (WAF, Authenticated Origin Pulls) → reverse proxy → tunnel → container on TrueNAS → TrueNAS API (read-only roles)`. The details and every decision behind them are in [docs/design.md](docs/design.md).

## Documents
[Design contract](docs/design.md) · [Status](docs/status.md) · [Docs index](docs/README.md) · [Security policy](SECURITY.md)

## License
Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). TrueNAS is a trademark of iXsystems, Inc. This is an independent community project, not affiliated with iXsystems or Anthropic.
