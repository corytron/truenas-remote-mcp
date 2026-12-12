# Status

_Last updated 2026-12-12._

**Stage:** design contract drafted ([design.md](design.md)), awaiting owner approval in #1. No code yet. Nothing deployed.

## Done before the repository existed
- Research: [research/2026-12-12-api-auth-edge.md](research/2026-12-12-api-auth-edge.md), with key facts confirmed read-only on a live TrueNAS 25.10.8.
- The owner's edge was prepared (private details in the owner's local notes): the origin accepts Cloudflare ranges only, **Authenticated Origin Pulls is on with a private-CA client certificate** (design D16), LAN DNS was fixed, the Cloudflare automation token was scoped, and Bot Fight Mode was confirmed off.

## Open work
Phase issues on the project board, in order: TrueNAS client and fake middleware, change tracker and GPU Monte Carlo, OAuth/passkey front door, MCP tools, container and release pipeline, restricted-role proof in a TrueNAS VM, then the approval-gated deployment (NAS app, VPS proxy + AOP, Cloudflare rules) and connecting the client.
