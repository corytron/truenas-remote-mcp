# The docs folder

What each file here is for, and whether it describes the server as it is now or is a dated record.

One rule runs through all of them: [status.md](status.md) is the single page of the present. Every other note keeps its history as written; where a note and `status.md` disagree about the present, `status.md` and the code win. What each release changed is in [`CHANGELOG.md`](../CHANGELOG.md); the working rules of the AI sessions that build the server are in [`CLAUDE.md`](../CLAUDE.md).

## Start here
- [status.md](status.md): what is true now, what is released, what is open.
- [install.md](install.md): installing the server from the TrueNAS web UI and connecting it (placeholder: this page is being written, see issue #27).
- [../deploy/README.md](../deploy/README.md): the deploy templates and their placeholders.

## Contracts
- [design.md](design.md): the contract every change builds against, with a numbered decision index (§10) and open items (§11).

## Research
- [research/2026-12-12-api-auth-edge.md](research/2026-12-12-api-auth-edge.md): TrueNAS 25.10 API and roles, Claude connector auth, Go libraries, Cloudflare. The sources behind the contract.

## Reviews
None filed as documents yet; review findings live in the pull requests and issues they came from.

Labels used above: **current** = kept true for the server as it is; **contract** = the specification a feature is built against; **record** = a dated note that stays as written.
