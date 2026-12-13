# Status

The single page that says what is true now. Notes under "Done before the repository existed" are the record as written.

## Now (2026-12-13)
- **Released:** `v1.0-beta.1` (prerelease, codename Elliot): the TrueNAS client, change tracker, OAuth and passkey front door, MCP tools and the signed container image are built and merged; the restricted TrueNAS role is proved on a real 25.10. What changed: [CHANGELOG.md](../CHANGELOG.md).
- **Repository hygiene (#29):** changelog, contributing, security and conduct pages, issue forms, named CI jobs with an aggregate `Checks`, label sync, code scanning triage, Scorecard, release notes written from the changelog.
- **Not done:** the install guide without a shell (#27), the README rewrite, and the owner-approved deployment (NAS app, proxy and Authenticated Origin Pulls, Cloudflare rules) and connecting the client (#9, #10, #11).

_Last updated 2026-12-13._

**Stage:** design contract approved 2026-12-12 ([design.md](design.md)); built, first prerelease out, nothing deployed yet.

## Done before the repository existed
- Research: [research/2026-12-12-api-auth-edge.md](research/2026-12-12-api-auth-edge.md), with key facts confirmed read-only on a live TrueNAS 25.10.8.
- The owner's edge was prepared (private details in the owner's local notes): the origin accepts Cloudflare ranges only, **Authenticated Origin Pulls is on with a private-CA client certificate** (design D16), LAN DNS was fixed, the Cloudflare automation token was scoped, and Bot Fight Mode was confirmed off.

## Open work
Phase issues on the project board, in order: TrueNAS client and fake middleware, change tracker and GPU Monte Carlo, OAuth/passkey front door, MCP tools, container and release pipeline, restricted-role proof in a TrueNAS VM, then the approval-gated deployment (NAS app, VPS proxy + AOP, Cloudflare rules) and connecting the client.
