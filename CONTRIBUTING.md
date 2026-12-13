# Contributing

This is a personal project, offered as is: there is no roadmap and no support
obligation. Bug reports and pull requests are welcome all the same. This page
says what a contribution has to respect and how it reaches `main`; the
[README](README.md) says what the server does, and
[`docs/design.md`](docs/design.md) is the contract it is built against.

## License of contributions

Contributions are accepted under the Apache License 2.0 (License §5, inbound
= outbound): by submitting a pull request you agree that your contribution is
licensed under the same terms as the project, without any additional terms or
conditions. No contributor agreement is needed. Signing off your commits
(`git commit -s`) is welcome but optional.

## What never goes into the repository

- **Private data.** This repository is public. Never a real hostname, a LAN or
  public address, a TrueNAS API key, a token, a private key, a certificate
  other than a public one, or the name of a real app or pool, in any file,
  issue, pull request or commit message. Use the placeholders listed at the
  top of [`docs/design.md`](docs/design.md) (RFC 5737 ranges, `example.com`
  names). `tools/check.sh` runs gitleaks with the repository's rules
  (`.gitleaks.toml`) over the tree and the history, GitHub's secret scanning
  with push protection is on, and a leak that reaches a pull request stays in
  its history.
- **Text from other projects' documentation** beyond what a citation needs.
  Facts in your own words, with a source, are fine.
- **Logos or trade dress** of iXsystems, Cloudflare or Anthropic, or wording
  that suggests affiliation or endorsement.

## Conventions

- **Spec first.** `docs/design.md` is the contract. A change cites the section
  it builds against; a departure from it updates the contract in the same pull
  request. A decision made in a conversation goes into the decision index
  (§10) or an issue.
- **Go.** `gofmt` clean, `go vet`, staticcheck and `govulncheck` clean, tests
  next to the code. A change of behaviour comes with a test; the fake
  TrueNAS middleware in `test/fake/` is the way to test against the API.
- **Security-sensitive code** (`internal/oauth`, `internal/passkey`,
  `internal/session`, the edge config in `deploy/`) gets a security review in
  its pull request; fix what the review finds as blocking or major.
- **Stored data has a format version** (design §7.1). A change to what is
  stored, or how, raises `datafmt.Current`, adds a migration step and a test,
  and adds a CHANGELOG line; the upgrade test must stay green.
- **The change tracker has two implementations** (Go and the GPU simulation
  in `sim/`). Change both in the same pull request and keep the shared
  fixture passing.
- **Texts users read** (tool descriptions, error codes, the install guide) are
  part of the contract; change them together.
- **Commits.** Small, working steps with clear messages and the issue number
  in the subject, `(#N)`.

## Checks

One script runs every check, the same way on your machine and in CI:

```sh
tools/check.sh              # everything, before a pull request
tools/check.sh go           # one part: secrets | go | workflows | changelog
```

| Part | What it runs |
| --- | --- |
| `secrets` | `gitleaks dir` and `gitleaks git` with `.gitleaks.toml`, and on the owner's machine `local/private-patterns.txt` |
| `go` | `gofmt`, `go vet`, `go test`, a short fuzz run, staticcheck, `govulncheck` |
| `workflows` | `actionlint` over `.github/workflows/` |
| `changelog` | `go run ./tools/changelog check`: the format of `CHANGELOG.md` and the codename files |
| `upgrade` | `tools/upgrade-test.sh`: the latest release's image writes data, this tree's build must read it (needs Docker and `gh`) |

CI runs the same script in jobs named **Go checks**, **Secrets and private
data**, **Workflow lint**, **Upgrade test** and **Image** (a container build and a Trivy scan),
and a final **Checks** job that is green only when all of them are. gitleaks
and actionlint are release binaries you install yourself; `tools/check.sh`
says which one is missing. Every action in a workflow is pinned to a full
commit SHA with the version in a trailing comment, and every job declares the
least `permissions:` it needs.

## Pull request checklist

- For anything bigger than a typo, an issue comes first; the branch is
  `<kind>/<N>-<slug>` from `main` and the pull request says `Closes #N`.
- `tools/check.sh` passes.
- The pull request names the `docs/design.md` section it builds against.
- A change to what the server does, or to what its documentation says, adds a
  line under `## Unreleased` in `CHANGELOG.md`, written for the people who run
  it, with the issue number. The Release workflow writes the release notes
  from it.
- `docs/status.md` is updated if what runs or what is open changed.
- A new document: decide whether visitors of the project page would find it
  useful, and if so link it from the README's **Documents** line; a design
  note goes in `docs/README.md`.
- No private data (see above).
- Say whether you ran it on a real TrueNAS, and with which version; an
  untested change is fine if it says so.

## Labels and merging

Issues and pull requests carry the labels in `.github/labels.json`, which a
workflow keeps in sync (it creates and updates labels and never deletes one).
The issue forms set `bug` or `enhancement`; the maintainer adds the rest.
`security` also marks the one issue the code scanning workflow keeps, and
`dependencies` marks Dependabot's pull requests. Labels sort issues and pull
requests only: the release notes are written from `CHANGELOG.md`.

A pull request is merged by the maintainer once the required checks are green,
the branch is up to date with `main` and every review conversation is
resolved. The one exception is Dependabot's weekly update of the pinned
actions, proposed no sooner than seven days after an upstream release
(security updates come at once), which merges on its own when the checks
pass. Updates of Go modules and the base image are reviewed like any other
pull request.

## Reporting a problem

Open a GitHub issue with the bug report form. Questions go to
[Discussions](https://github.com/corytron/truenas-remote-mcp/discussions).
For something security-sensitive use GitHub's private vulnerability reporting
([SECURITY.md](SECURITY.md)) instead of a public issue. Everyone taking part
follows the [code of conduct](CODE_OF_CONDUCT.md).
