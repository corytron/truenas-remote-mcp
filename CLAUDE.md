# truenas-remote-mcp

Remote MCP server for TrueNAS SCALE (Go, public, Apache-2.0). Run like the owner's Hue and Apple TV projects: spec-driven, with GitHub as the extended context.

## Rules
- **Spec first.** `docs/design.md` is the contract. Every change cites its section, and a departure updates the contract in the same PR. A decision made in chat goes into the decision index (§10) or an issue in the same session.
- **GitHub flow:** issue → branch `<kind>/<N>-<slug>` from `main` → PR "Closes #N" → `gh pr merge --auto --merge --delete-branch`. Never push to `main`. Questions for the owner go in an issue labelled `question`.
- **Public repo, private data:** no real hostnames, LAN or public IPs, tokens, keys, or the owner's app or pool names in any tracked file, issue, PR or commit. Placeholders are at the top of `docs/design.md`. Real values, the placeholder map and the ops log live in `local/` (gitignored), starting with `local/ops-log.md`. A leak in a PR stays in history.
- **Infrastructure (NAS, VPS, Cloudflare):** read freely. Every change is proposed with exact commands and undo, and runs only after the owner's OK. Log it in `local/ops-log.md`. The Cloudflare token is `local/cloudflare.token` (never print it). SSH aliases: `truenas`, `vps-wg`.
- **Security-sensitive code** (`internal/oauth`, `internal/passkey`, `internal/session`, the edge config): one reviewer per PR; fix blockers and majors; file the rest.
- **GPU:** the change-tracker Monte Carlo goes through `~/projects/gpu-toolkit` (`gpu_toolkit.gpu.acquire`). The GPU port follows the Go tracker: change both in the same PR, and keep the shared fixture passing.

## Commands
- `tools/check.sh` before every commit. It is what CI runs: private-data scan and gitleaks now, and the Go checks once code lands.

Layout (as code lands): `cmd/truenas-remote-mcp/`, `internal/{truenas,changes,mcp,oauth,passkey,session,config}/`, `test/fake/`, `sim/` (GPU), `deploy/` (templates with placeholders), `tools/`, `docs/`, `local/`.
