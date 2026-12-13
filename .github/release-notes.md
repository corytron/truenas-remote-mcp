{codename_note}

Released {date}.

### What changed in {version}

{changes}

### Install

Pull `{image}:{tag}` (digest `{digest}`) and run it as a TrueNAS custom app: see the [install guide](https://github.com/{repo}/blob/{tag}/docs/install.md) and the [deploy templates](https://github.com/{repo}/tree/{tag}/deploy).

### Roll back

Point the app back at the previous tag or digest on the [Releases page](https://github.com/{repo}/releases); the data volume is compatible across 1.x.

### Verify the image

```sh
cosign verify {image}@{digest} \
  --certificate-identity-regexp '^https://github.com/{repo}/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type spdxjson {image}@{digest} \
  --certificate-identity-regexp '^https://github.com/{repo}/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image is built for linux/amd64 and linux/arm64 with build provenance and an SPDX SBOM. A tag that fails either check was not built by the Release workflow: do not run it, and report it ([SECURITY.md](https://github.com/{repo}/blob/{tag}/SECURITY.md)).

Every release so far: [CHANGELOG.md](https://github.com/{repo}/blob/main/CHANGELOG.md).

### License

Apache License 2.0. TrueNAS is a trademark of iXsystems, Inc. This project is not affiliated with iXsystems or Anthropic.
