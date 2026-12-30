<p align="center"><img src="docs/assets/logo.svg" alt="truenas-remote-mcp" width="290" height="40"></p>

# truenas-remote-mcp

[![CI](https://github.com/corytron/truenas-remote-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/corytron/truenas-remote-mcp/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/corytron/truenas-remote-mcp/badge)](https://scorecard.dev/viewer/?uri=github.com/corytron/truenas-remote-mcp)
[![Latest release](https://img.shields.io/github/v/release/corytron/truenas-remote-mcp?include_prereleases)](https://github.com/corytron/truenas-remote-mcp/releases)
[![License](https://img.shields.io/github/license/corytron/truenas-remote-mcp)](LICENSE)

**Documents:** [Install guide](docs/install.md) · [Design contract](docs/design.md) ·
[Changelog](CHANGELOG.md) · [Current state](docs/status.md) · [Docs index](docs/README.md) ·
[Security policy](SECURITY.md) · [License](LICENSE) and [notice](NOTICE)

A **remote MCP server for TrueNAS SCALE**: Claude (claude.ai custom connectors, scheduled Claude tasks, Claude Code) reads your NAS's alerts and pending app updates over the internet, safely. It runs as a TrueNAS custom app behind an HTTPS edge, with its own OAuth 2.1 sign-in protected by your passkey, and logs in to TrueNAS with a dedicated key that reads alerts and apps, and can update apps only if you turn that on.

An independent personal project, offered as is. It is not affiliated with, endorsed by or supported by iXsystems (TrueNAS) or Anthropic (Claude); see [License and trademarks](#license-and-trademarks). To try it: [what you need](#what-you-need), then the [install guide](docs/install.md).

## What it does

Most TrueNAS MCP servers run on your own computer over stdio. This one sits on the public internet, so a cloud assistant can reach it:

- **Alerts:** every current TrueNAS alert, with its level explained (INFO … EMERGENCY, ranked 1–7).
- **App updates:** installed apps with a new catalog version or a newer container image.
- **App updates from Claude (optional, off by default):** `update_app` previews updates for one or more apps, then updates them when you ask, one at a time by default, and `get_update_batch` shows how far they are.
- **Start, stop and redeploy (optional, off by default):** `control_app` starts, stops or redeploys one or more apps you name (in parallel), after one preview. It has its own flag (`TRUENAS_MCP_ENABLE_APP_CONTROL`), its own consent checkbox, and uses the same `APPS_WRITE` role as app updates. It always refuses this server's own app.
- **App logs (optional, off by default):** `get_app_logs` reads the newest log lines of one or more apps (up to 10 at once, up to 100,000 lines each, with `contains`, `since`, `level` and paging to find them) so Claude can say why it is failing. Secret-looking values are hidden and the total is capped, but log text does leave the NAS, so it has its own flag, its own consent checkbox and needs only `APPS_READ`.
- **Why did it stop? (optional for the logs, off by default):** `list_vms` shows each virtual machine and its state, `list_jobs` the newest TrueNAS jobs, `get_system_load` CPU, memory, network and disk load, and the change feed reports a VM that stops within about a minute. `get_system_logs` reads the NAS's kernel and system logs and a VM's QEMU log, so Claude can tell a guest shutdown from a crash. It has its own flag, its own consent checkbox, and the kernel and system logs need a read-only mount of the NAS's `/var/log`. Needs `VM_DEVICE_READ`; display passwords are never shown.
- **Change feed:** `get_changes(cursor)` returns only what is new or resolved since the last call, so a scheduled assistant tells you only when something changed.

And what keeps it safe:

- **Narrow access.** The TrueNAS user `truenas-mcp` has a privilege with only `ALERT_LIST_READ` and `APPS_READ` (or `APPS_WRITE` if you enable app updates or app control), plus seven optional read roles for the health tools; never Readonly Admin. No shell, alert, install or delete tools; start, stop and redeploy exist only as the optional `control_app`, limited to those three TrueNAS calls and never on this server's own app.
- **App updates are opt-in and guarded:** off unless `TRUENAS_MCP_ENABLE_APP_UPDATES=true`; a separate OAuth scope you approve on the consent page; a preview before every update; only `app.upgrade` and `app.pull_images` are ever called; one update at a time, each logged. **Honest risk:** TrueNAS has no role narrower than `APPS_WRITE`, which also allows creating apps, so a stolen key would mean full control of the NAS (D27).
- **You sign in with a passkey;** no passwords. Claude gets short-lived tokens you can revoke on a `/sessions` page.
- **The API paths answer only Anthropic's published addresses** at the edge.
- **A locked-down container:** distroless, non-root, read-only filesystem, no capabilities, 128 MB, signed images pinned by digest.

```
Claude ──HTTPS──> edge (Cloudflare Tunnel or your proxy) ──> app on TrueNAS ──> TrueNAS API (alerts + apps)
```

## Status and compatibility

**Beta** (1.0 prereleases). The full flow is built and tested against a fake TrueNAS and a real TrueNAS 25.10 VM; the install guide is being checked by its first tester. See [docs/status.md](docs/status.md).

### What you need

- TrueNAS SCALE **25.10 or later** (the restricted roles were proven on 25.10.8)
- a domain name you control
- an edge: a free Cloudflare account (Cloudflare Tunnel), or your own reverse proxy on a VPS or router
- a device that holds a passkey (phone, laptop, or security key)
- a claude.ai plan with custom connectors

No SSH is needed: the whole install is done in the TrueNAS web interface, including one command in its built-in **System > Shell** page.

### Limits

Reads only, plus app updates if you enable them; one owner, one NAS. Full list: [install guide, Limits](docs/install.md#14-limits).

## Install

Follow **[docs/install.md](docs/install.md)**. In short:

1. In TrueNAS, create a user `truenas-mcp` with no password, a privilege with `ALERT_LIST_READ` + `APPS_READ` (or `APPS_WRITE` for app updates) and, optionally, the seven health read roles, and an API key for it.
2. Create a dataset with the **Apps** preset.
3. **Apps > Discover Apps > Custom App ⋮ > Install via YAML**: paste the guide's YAML with your image digest, addresses and key.
4. Read the NAS certificate fingerprint from the app's log, check it in your browser, paste it in.
5. Give the app a public HTTPS name (Cloudflare Tunnel or your proxy), with the API paths limited to Anthropic's addresses.
6. Enrol your passkey: type the one-time code from the log into the server's setup page (not into a password app), and let your device save the passkey; then add `https://mcp.example.net/mcp` as a custom connector in claude.ai.

Images: `ghcr.io/corytron/truenas-remote-mcp`, `linux/amd64` and `linux/arm64`, signed with cosign. Each release's notes give the tag and digest.

## Updating

Check the release notes, optionally verify the signature, then edit the app and change the image tag **and** digest. Your passkey and connections are kept in the dataset. Details and rollback: [install guide, Updating](docs/install.md#10-updating).

```
cosign verify ghcr.io/corytron/truenas-remote-mcp@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/corytron/truenas-remote-mcp/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Use it

Turn the connector on in a chat and ask, for example, "Are there any alerts on my NAS at WARNING or above?" or "Which of my apps have updates?". The tools are `get_overview` (start here for a general question), `list_alerts`, `list_app_updates`, `get_changes` and the health reads `get_pools`, `get_disks`, `get_snapshot_tasks`, `get_system_status`, `list_apps`, `get_app_stats`, `list_vms`, `list_jobs` and `get_system_load`, plus `get_system_logs` when system logs are enabled, `get_app_logs` when app logs are enabled, `control_app` when app control is enabled ("Restart my nextcloud app"; it shows a preview first), `control_vm` when VM control is enabled and `edit_vm`, `edit_vm_device`, `create_vm`, `delete_vm`, `convert_vm_disk` and `get_vm_options` when VM management is enabled ("Remove the CD drive from my test VM"; each shows a preview first, and destroying a disk needs the VM's name typed again) and `update_app` and `get_update_batch` when app updates are enabled ("Update all my out-of-date apps — preview first"); see [install guide, Using it](docs/install.md#part-8-using-it). Manage connections and passkeys at `https://<your host>/sessions`.

## Help and security

- **Troubleshooting:** every log message and what to do: [install guide, Troubleshooting](docs/install.md#12-troubleshooting).
- **Reporting a problem:** open an [issue](https://github.com/corytron/truenas-remote-mcp/issues). Never paste your API key, setup code, fingerprint-plus-address, or real hostnames.
- **Security:** report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Contributing

The project is spec-driven: [docs/design.md](docs/design.md) is the contract, and every change cites its section. Work goes issue → branch → pull request. `tools/check.sh` runs the same checks as CI (private-data scan, gitleaks, gofmt, vet, staticcheck, govulncheck, tests). Build from source with Go (the version in `go.mod`) or `docker build .`.

## License and trademarks

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

TrueNAS is a trademark of iXsystems, Inc. Claude and Anthropic are trademarks of Anthropic, PBC. Cloudflare is a trademark of Cloudflare, Inc. This is an independent community project, not affiliated with, endorsed by or supported by iXsystems or Anthropic.
