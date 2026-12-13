{codename_note}

**A prerelease for testing**, not a release: {version}, built {date}, published so that it can be tried before the release. GitHub marks it Pre-release and never Latest, and the `latest` image tag is not moved.

### What to try

{changes}

### Install

Pull `{image}:{tag}` (digest `{digest}`) and run it as a TrueNAS custom app: see the [install guide](https://github.com/{repo}/blob/{tag}/docs/install.md) and the [deploy templates](https://github.com/{repo}/tree/{tag}/deploy).

### Going back

Point the app back at the previous tag or digest on the [Releases page](https://github.com/{repo}/releases). Going back has not been tested between prereleases, so check the server's log afterwards rather than assume.

### Feedback

Report what you tried and what you saw with the [bug report form](https://github.com/{repo}/issues/new?template=bug_report.yml), or in [Discussions](https://github.com/{repo}/discussions). Replace hostnames and addresses with placeholders, and never paste a key or token. Report a security problem privately, as the [security policy](https://github.com/{repo}/security/policy) says, never in an issue.

### Verify the image

```sh
cosign verify {image}@{digest} \
  --certificate-identity-regexp '^https://github.com/{repo}/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

A tag that fails the check was not built by the Release workflow: do not run it, and report it.

### License

Apache License 2.0. TrueNAS is a trademark of iXsystems, Inc. This project is not affiliated with iXsystems or Anthropic.
