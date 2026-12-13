Closes #<!-- the issue this fixes; open one first for anything bigger than a typo -->

**Contract:** which section of `docs/design.md` this builds against, or changes (and why).

**Checks:** `tools/check.sh` passed locally. No real hostnames, addresses, tokens or owner names (design §9.4).

## Checklist

- [ ] **Changelog.** A change to what the server does or what its documentation says has a line under `## Unreleased` in `CHANGELOG.md`, written for the people who run it, with the issue number.
- [ ] **Status.** `docs/status.md` is updated if what runs or what is open changed.
- [ ] **Docs.** A new document: decided whether visitors would find it useful and, if so, linked it from the README's Documents line (a design note goes in `docs/README.md`).
- [ ] **Security review.** If this touches `internal/oauth`, `internal/passkey`, `internal/session` or the edge config, one reviewer has looked at it, and blockers and majors are fixed (the rest filed). Say who or where.
