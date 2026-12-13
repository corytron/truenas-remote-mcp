# Deploying truenas-remote-mcp

Contract: `docs/design.md` §7. All values below are placeholders.

1. **Choose a release.** Note the version tag and the image digest from the GitHub Release page.
2. **Verify the signature** (before every upgrade):
   ```
   cosign verify ghcr.io/corytron/truenas-remote-mcp@<digest> \
     --certificate-identity-regexp '^https://github.com/corytron/truenas-remote-mcp/\.github/workflows/release\.yml@refs/tags/v' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```
3. **Create the datasets.** `<data>` (bbolt state) owned by uid/gid 65532; `<secrets>` owned by 65532, mode 0700.
4. **Create the secrets** (files, mode 0400, owner 65532, one trailing newline at most):
   - `nas_api_key`: API key of the read-only TrueNAS user (§4).
   - `cursor_key`: `openssl rand -base64 32` (at least 16 bytes).
   - `session_key`: `openssl rand -base64 48` (at least 32 bytes).
5. **Configure.** `cp .env.example .env` and fill it in. Keep `.env` out of git.
6. **Install.** In the TrueNAS UI: Apps > Discover Apps > Install via YAML, paste `compose.yaml` with the values from `.env` substituted, or run `docker compose --env-file .env up -d` from a shell.
7. **Check.** `docker compose ps` shows `healthy`; `curl http://<bind-addr>:8920/healthz` returns `{"status":"ok"}`.
8. **First sign-in.** Register the owner passkey with the bootstrap code (§3.5).
9. **Edge.** Point the reverse proxy at `<bind-addr>:8920` and restrict the NAS firewall to the tunnel source (§7, O4).

**Upgrade:** repeat steps 1, 2, then edit `TRUENAS_MCP_VERSION` and `TRUENAS_MCP_DIGEST` and re-run `up -d`. **Rollback:** restore the previous pair.
