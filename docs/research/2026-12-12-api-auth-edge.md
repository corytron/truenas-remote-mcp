# Research: TrueNAS API, Claude connector auth, Go libraries, Cloudflare (2026-12-12)

Input to `docs/design.md`. Facts as of the date; the contract holds the decisions.

Marks: VERIFIED = read in primary source this session; ASSUMED = inferred or not confirmed.
TrueNAS source refs are github.com/truenas/middleware at tag `TS-25.10.8` (latest 25.10.x tag seen), path prefix `src/middlewared/middlewared/` abbreviated `mw/`.
No LAN host was accessed.

## 1. TrueNAS 25.10 API, auth, roles

**Endpoint. VERIFIED.** `mw/main.py:286` registers `GET /api/{version}` as `RpcWebSocketHandler` (JSON-RPC 2.0 over WebSocket). `main.py:212` maps the version key `"current"` to the current API, and `mw/api/current.py` does `from .v25_10_5 import *`. So `wss://<host>/api/current` is the unversioned path. Pinned versions such as `/api/v25.10.0` also exist (naming assumed from `mw/api/v25_10_0` dirs: ASSUMED). Also `GET /api/versions` and `/api/boot_id` (main.py:1440-1441).
Docs: https://api.truenas.com/v25.10/jsonrpc.html says only "initiates a WebSocket connection to the TrueNAS API endpoint". It does not give the path. Forum report of `wss://host:444/api/current` working on 25.10.1: https://forums.truenas.com/t/truenas-scale-25-10-goldeye-is-rest-deprecated-for-zfs-is-websocket-json-rpc-now-the-only-supported-api/63605 (user report).

**Legacy `/websocket`. VERIFIED present, not removed in 25.10.** `main.py:1443` still `add_route('GET', '/websocket', self.ws_handler)`. I found no official deprecation statement for it. What is deprecated is REST (deprecated 25.04; per 25.10 release notes removal planned for 26.04; 25.10.1+ raises alerts on REST use). https://www.truenas.com/docs/scale/27/gettingstarted/deprecations/ says REST "is removed in TrueNAS 27". The 26 and 27 docs disagree on timing, so use JSON-RPC only. Use `/api/current` and do not use `/websocket`.

**Login. VERIFIED.** `auth.login_with_api_key(api_key)` exists (`mw/plugins/auth.py:1164`, `authentication_required=False`). The key string is `<id>-<key>` (auth.py:~886 comment). But the 27 deprecations page says `auth.login` and `auth.login_with_api_key` are "deprecated and scheduled for removal in TrueNAS 28" (the page text I fetched said 28; the earlier search snippet said 27, so I treat the version as unclear). The replacement is `auth.login_ex` with `{"mechanism":"API_KEY_PLAIN","username":"<user>","api_key":"<id>-<key>"}`. Model: `mw/api/v25_10_0/auth.py:97-104` (`AuthApiKeyPlain`: mechanism, username, api_key, login_options). `SCRAM` is also offered per the 27 page. Recommendation: use `auth.login_ex` API_KEY_PLAIN. Needs the username of the key owner. Failed key lookups sleep 1-2 s (auth.py:~1175), so do not retry in a tight loop.

**Roles. VERIFIED** (`mw/role.py` at TS-25.10.8):
- `ALERT_LIST_READ` (line 79, no includes), `ALERT_LIST_WRITE` (80), `ALERT_READ` includes ALERT_LIST_READ (83), `ALERT_WRITE` (84).
- `CATALOG_READ` (129), `APPS_READ` includes CATALOG_READ (133), `APPS_WRITE` (134).
- `READONLY_ADMIN` (line 260) = all roles ending in `_READ` (`Role(includes=[r for r in ROLES if r.endswith('_READ')])`).
- `alert.list`: `@api_method(AlertListArgs, AlertListResult, roles=['ALERT_LIST_READ'])` (`mw/plugins/alert.py:373`). `alert.dismiss`/`restore` need `ALERT_LIST_WRITE` (426, 462).
- `app.query`: `mw/plugins/apps/crud.py` Config has `role_prefix = 'APPS'` (line 33), `@filterable_api_method` (line 37). `filterable_api_method` with a role_prefix gives `<PREFIX>_READ` for query (mechanism ASSUMED from the framework; the decorator source was not read). So `app.query` needs `APPS_READ`. Explicit `roles=['APPS_READ']` appears on `app.config` (crud.py:90).
- So the minimum is `ALERT_LIST_READ` + `APPS_READ`. `READONLY_ADMIN` is a superset (all `*_READ`) and is broader than needed.

**API key bound to a limited user. VERIFIED/ASSUMED.** API key entries carry `username` and `user_identifier` (`mw/api/v25_10_0/api_key.py:30-38`; create takes `username`, `user_identifier` excluded at line 65), plus optional `expires_at` (line 38). Roles come from the user's privileges. VERIFIED that a key is tied to a user. ASSUMED that a custom Privilege (Credentials > Local Groups/Privileges) with roles `ALERT_LIST_READ` + `APPS_READ` can be assigned to a dedicated non-root local user whose key then gets only those roles. Test on a disposable VM.

## 2. app.query update fields, alerts, events

**Fields. VERIFIED** (`mw/api/v25_10_0/app.py:101-131`, `AppEntry`): `name`, `id`, `state` (CRASHED/DEPLOYING/RUNNING/STOPPED/STOPPING), `upgrade_available: bool`, `latest_version: str|None` ("null if no updates available"), `image_updates_available: bool`, `custom_app: bool`, `migrated: bool`, `human_version`, `version` (installed), `metadata: dict`, `active_workloads`, `notes`, `portals`, `version_details` (optional), `config` (optional, only if requested).

**Logic. VERIFIED** (`mw/plugins/apps/ix_apps/query.py:29-45, 117-135`):
- Catalog (non-custom) app: `upgrade_available = parse_version(installed metadata version) < parse_version(latest in catalog)`; `latest_version` is the catalog version string.
- Custom app, or the ix-apps app: `upgrade_available` is forced True if `image_updates_available`, and `latest_version` is None.
- `image_updates_available` is true if any workload image tag is in the image update cache (checked for all apps).
- For a catalog app, image-only updates set `image_updates_available` but not `upgrade_available`.
So filter `[["upgrade_available","=",true]]` (what middleware itself does) and also report `image_updates_available` separately. `app.upgrade_summary` (v25_10_0/app.py:~465-510) gives `latest_version`, `latest_human_version`, `available_versions_for_upgrade`, changelog (it is probably an `APPS_WRITE` call; not checked).

**Own alert for app updates. VERIFIED.** `AppUpdateAlertClass` in `mw/alert/source/applications.py:47-62`: class `AppUpdate` (klass derived from the name), category APPLICATIONS, level INFO, title "Application Update Available", text "Updates are available for %(count)d application%(plural)s: %(apps)s". It is a OneShot alert: one consolidated alert for all apps. `app.update_app_upgrade_alert` (`mw/plugins/apps/upgrade.py:240-257`) deletes and recreates it from `app.query [['upgrade_available','=',True]]`. It is called after upgrade (upgrade.py:102,167), after delete (crud.py:337) and by `check_upgrade_alerts` (a periodic job; schedule not checked: ASSUMED). So `alert.list` shows app updates, but only with the lag of the catalog and image checks, and it would be hidden if the alert class is disabled or dismissed. Calling `app.query` directly is more accurate for per-app detail.

**Events. VERIFIED.** `alert.list` event declared in `mw/plugins/alert.py:236-250` (`roles=["ALERT_LIST_READ"]`, ADDED/CHANGED/REMOVED with `id` and `fields: Alert`). It is sent via `send_event("alert.list", "ADDED"|"CHANGED"|"REMOVED", ...)` (alert.py:479, 482, 576). The JSON-RPC server pushes `collection_update` notifications `{collection, event, id, fields}` (docs jsonrpc page; `mw/api/base/server/ws_handler/rpc.py` `send_event` ~line 148-170). Subscribe method: docs nav lists `core.subscribe` / `core.unsubscribe`; `rpc.py:131` has `subscribe(ident, name)` (exact JSON-RPC params for `core.subscribe`: ASSUMED `["alert.list"]`; test it). `app.query` has `event_send = False` (crud.py:32), so there is no app collection event stream. A reasonable design is to subscribe to `alert.list` for a cache-invalidation signal and poll `app.query` (e.g. every few minutes, or on tool call) for apps. The AppUpdate alert's ADDED/CHANGED/REMOVED event is itself a trigger.

## 3. alert.list fields. VERIFIED (`mw/api/v25_10_0/alert.py:19-48`, class `Alert`)
`uuid: str`, `source: str`, `klass: str`, `args: Any`, `node: str`, `key: str` (long), `datetime` (aliased from `datetime_`), `last_occurrence: datetime`, `dismissed: bool`, `mail: Any`, `text: str` (long, raw template), `id: str`, `level: str` (enum from `AlertLevel`: INFO, NOTICE, WARNING, ERROR, CRITICAL, ALERT, EMERGENCY; the level list is ASSUMED from memory, not read this session), `formatted: str|None` (rendered text; prefer this for display), `one_shot: bool`. Datetimes serialise as `{"$date": <ms>}` in the JSON-RPC (ASSUMED from TrueNAS convention; verify in test). Treat `args`/`formatted`/`text` as untrusted text for output to the model.

## 4. Claude custom connector auth. VERIFIED
Sources: https://claude.com/docs/connectors/building/authentication , https://claude.com/docs/connectors/building/lazy-authentication.md , https://support.claude.com/en/articles/11175166 , MCP spec https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization .

- **Discovery:** an unauthenticated request must get `401` with `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource[/mcp]"` (optional `scope="..."`). Claude ignores that header on a `200`. If there is no pointer it probes `/.well-known/oauth-protected-resource/<mcp-path>` then `/.well-known/oauth-protected-resource`. A `200` with `isError:true` never starts sign-in.
- **RFC 9728 document:** `resource` must exactly equal the MCP URL the user types, including the path. `authorization_servers[0]` is the issuer (Claude uses only the first entry). `scopes_supported` is used if the `401` has no `scope`.
- **RFC 8414 (or OIDC discovery) at the issuer:** must be reachable from Anthropic IPs, so any WAF has to allow the same ranges for the AS paths. Required fields: `authorization_endpoint`, `token_endpoint`, `code_challenge_methods_supported:["S256"]` (spec: absent means clients refuse), `grant_types_supported` with authorization_code + refresh_token.
- **CIMD:** Claude uses CIMD "normally" only if AS metadata has BOTH `"client_id_metadata_document_supported": true` AND `"none"` in `token_endpoint_auth_methods_supported` (public client, PKCE only, no secret). Otherwise it falls back to DCR (`registration_endpoint`). The AS must (spec + lazy-auth page): detect https URL `client_id`; fetch it (SSRF-hardened: block private/loopback/link-local resolution, redirects, size/time limits; the spec says SHOULD consider SSRF); require the document `client_id` to equal the URL exactly; validate `redirect_uri` exactly against `redirect_uris` (loopback port-agnostic); require JSON with `client_id`, `client_name`, `redirect_uris`; cache per HTTP headers; show the `client_id` URL host (not the self-asserted name) on the consent screen. For hosted Claude the callback is exactly `https://claude.ai/api/mcp/auth_callback`. Claude Code uses loopback `http://localhost/callback` and `http://127.0.0.1/callback` (port ignored) from `https://claude.ai/oauth/claude-code-client-metadata`.
  The exact hosted `client_id` URL that claude.ai sends for custom connectors is NOT stated in the pages I read. ASSUMED it is a claude.ai-hosted https URL. Capture it from the first `/authorize` request and then pin an allowlist (accept only `claude.ai` origin client_ids plus the exact callback). An allowlist is a spec-permitted "trust policy".
- **PKCE:** Claude always sends S256 `code_challenge`.
- **Resource indicators:** the MCP spec says clients MUST send RFC 8707 `resource` in authorize and token requests (canonical MCP URL, no trailing slash preferred). The server MUST validate the token audience equals itself, MUST reject tokens issued for others, and MUST NOT pass tokens through to TrueNAS. Mint access tokens with `aud` = the MCP resource URL. Whether claude.ai sends `resource` in practice was not directly confirmed (ASSUMED yes per spec); if absent, default to the single configured resource.
- **Refresh:** Claude refreshes on `401` and proactively up to 5 min before expiry. Requests `offline_access` only if the AS metadata lists it in `scopes_supported` (so list it). Use short-lived access tokens and ROTATE refresh tokens for public clients (spec MUST); return the new one in the same response. Bad refresh must return `invalid_grant`. `/token` must accept `application/x-www-form-urlencoded`. Time limits: 10 s for discovery/registration/token, 30 s for refresh.
- **403:** `insufficient_scope` with `WWW-Authenticate` (only if you add scope step-up; unlikely in v1).
- **DCR:** not required if CIMD is advertised properly (claude.com/docs says DCR is the fallback). Optionally keep a minimal DCR endpoint as a fallback for older clients (ASSUMED not needed). Anthropic advises CIMD over DCR for traffic.
- Other connector rules (support article): public internet reachable only from Anthropic's egress IPs, port 443 only, HTTPS. Custom connectors accept OAuth, static header token, or none.

## 5. Anthropic egress IPs. VERIFIED
Official page: https://platform.claude.com/docs/en/api/ip-addresses (fetched 2026-12-12). Outbound (Anthropic to your MCP server):
- `160.79.104.0/21`
- `153.61.208.0/20`
IPv6 outbound: none listed. Inbound (not relevant): `160.79.104.0/23`, `153.61.224.0/22`, `2607:6bc0::/48`. The page says the addresses are fixed and "don't change without notice", and that all customers share them, so do not use them as the only access control (OAuth remains the gate). Phased-out `34.162.46.92/32` etc. must not be allowlisted. Re-check the page periodically; consider a scheduled check.
Note: `claude-code` and other clients (user browsers) hit `/authorize` and the passkey page from the user's own IP, not Anthropic's, so the IP allowlist must NOT cover the browser-facing paths (`/authorize`, passkey ceremony, consent). Scope the allowlist to `/mcp`, `/token`, `/.well-known/*` and `/register` if any, and keep the owner-facing paths protected by other means. This is an implementation design point (ASSUMED needed; verify with a test).

## 6. Go ecosystem
**MCP Go SDK.** https://github.com/modelcontextprotocol/go-sdk . Latest release v1.9.1 (published 2026-12-07), pushed 2026-12-11, 5.4k stars, 84 open issues, not archived. VERIFIED via GitHub API. `go.mod` says go 1.26.0. README compat table: v1.7.0+ supports spec 2026-07-28 and also 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05. Maintained with Google; mature (post-1.0 since 2025).
- Streamable HTTP: `mcp.NewStreamableHTTPHandler` (an `http.Handler`) with `StreamableHTTPOptions` (`mcp/streamable.go:147`): `Stateless`, `EventStore`, `DisableLocalhostProtection` (DNS-rebinding guard: keep it on; also set the allowed host/Origin config if one exists, ASSUMED), `CrossOriginProtection`.
- Auth hooks: package `auth` (`auth/auth.go`): `RequireBearerToken(verifier TokenVerifier, &RequireBearerTokenOptions{ResourceMetadataURL, Scopes, AllowMissingExpiration})` middleware that returns 401 with `WWW-Authenticate resource_metadata` (needs `TokenInfo.Expiration` by default). `TokenVerifier func(ctx, token, *http.Request) (*TokenInfo, error)`. `TokenInfo{Scopes, Expiration, UserID, Extra}`; `UserID` also guards session hijack. `auth.ProtectedResourceMetadataHandler(*oauthex.ProtectedResourceMetadata)` serves RFC 9728. There are also client-side files `authorization_code.go`, `extauth/` (not needed).
- Recommendation: use it. Wrap the handler with `RequireBearerToken` + `ProtectedResourceMetadataHandler`. Write the verifier against our own AS (in-process: HMAC/opaque token lookup, check `aud`). Run stateless or pin sessions to `UserID`. Pin v1.9.x; check that the 401 includes `resource_metadata` pointing at an exact-match `resource` (test vs. Claude's rules).

**go-webauthn/webauthn.** https://github.com/go-webauthn/webauthn v0.18.2 (2026-09-19), pushed 2026-12-10, 1.4k stars, conformance tested per README, supports Go 1.26/1.27. Pre-1.0 (API breaks possible between 0.x): pin the version. Supports discoverable credentials (passkeys), `BeginDiscoverableLogin`/`FinishPasskeyLogin` (names from memory; ASSUMED, verify against v0.18). Recommendation: use it. RP ID = the public hostname, origin `https://<host>`, require user verification, store credential ID/public key/sign count/backup flags, single owner user, registration protected by a one-time bootstrap secret or a local-only CLI/command, and then disable registration.

**OAuth AS.** ory/fosite v0.49.0 (2024-12-12), repo pushed 2025-11-20 but last commits seen on the API were 2025-07; 2.6k stars, 66 open issues. It targets OIDC/OAuth2 with a heavy storage interface, no CIMD (ASSUMED, not seen in docs), and its DCR is not built in. Recommendation: for a single-owner, single-client, two-tool server a minimal custom AS is smaller and easier to audit. Needed: authorize (CIMD fetch + exact redirect match + passkey login + consent), token (code and refresh, PKCE S256 verify, refresh rotation with reuse detection, `aud` = resource), metadata endpoints, form-encoded `/token`, in-memory or small sqlite/bbolt store, opaque random tokens stored hashed. Use `golang.org/x/oauth2`-free code; reuse stdlib `crypto/rand`, `crypto/subtle`, `net/http`. Use fosite only if you later want a full OIDC provider. Fosite is a defensible alternative but then CIMD must be added by hand anyway.

## 7. Cloudflare
**Skip rule scoped to a hostname and IP set, block the rest. Mostly VERIFIED.**
- Free plan: 5 custom rules, "all actions except Log", no regex (https://developers.cloudflare.com/waf/custom-rules/ , fetched). Skip is therefore available on Free (the action list says so). VERIFIED for action availability, but plan-specific skip options were not checked individually.
- Skip options (https://developers.cloudflare.com/waf/custom-rules/skip/options/): phases `http_ratelimit`, `http_request_sbfm` (Super Bot Fight Mode), `http_request_firewall_managed`; products `bic` (Browser Integrity Check), `securityLevel`, `zoneLockdown`, `uaBlock`, `hot`, `waf`, `rateLimit`; "remaining custom rules in current phase". VERIFIED: **Bot Fight Mode (the Free plan feature) cannot be skipped**, and only Super Bot Fight Mode (paid) can.  Managed Challenge is an action and not a skip target (the Security Level/BIC products are what trigger challenges).
- Design (ASSUMED to work; test): 
  - Rule 1 (order first): expression `(http.host eq "mcp.example.net" and ip.src in {160.79.104.0/21 153.61.208.0/20})`, action Skip, with products `bic`, `securityLevel`, `uaBlock`, plus phases `http_ratelimit`, `http_request_sbfm` if available, plus "remaining custom rules".
  - Rule 2: `(http.host eq "mcp.example.net" and not ip.src in {160.79.104.0/21 153.61.208.0/20})`, action Block. Needs 2 of 5 free rules.
  - Leave Bot Fight Mode OFF for the zone (it cannot be bypassed by skip rules; it would challenge Anthropic IPs). This is a zone-wide setting and may affect other hostnames (ASSUMED; the toggle is zone-wide on Free).
  - Inline IP lists vs. named Lists: whether Free allows account Lists was not confirmed (docs page did not say), so use inline sets. Free inline set size limit not checked.
  - If the `/authorize` and passkey pages must be reachable by the owner's browser, exempt those paths in rule 2 (e.g. `and not starts_with(http.request.uri.path, "/authorize")`) or restrict by owner IP/country. `starts_with` on Free is permitted? The Free plan has no regex but standard operators and functions listed in docs; not checked (ASSUMED).

**Authenticated Origin Pulls. VERIFIED** (https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/): available on Free/Pro/Business/Enterprise. Three levels: Global (Cloudflare-provided cert shared across all accounts, proves only "came from Cloudflare", not from your zone), Zone-level (your uploaded cert, all proxied traffic, overrides global), Per-hostname (your cert, overrides the others). Does not apply when SSL mode is Off or Flexible; not compatible with Cloudflare Tunnel. Caveat quoted: if your origin trusts a CA shared with other holders, chain validation alone accepts other certs, so validate the exact leaf or use your own CA. Recommendation: zone-level or per-hostname with your own CA and cert, SSL mode Full (strict) and a Cloudflare Origin CA / public cert on Caddy. The Cloudflare origin-pull CA URL was not on the fetched page (ASSUMED `https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem` from memory: verify before use; unneeded if you use your own cert).
**Caddy. VERIFIED** (https://caddyserver.com/docs/caddyfile/directives/tls): 
```
mcp.example.net {
	tls {
		client_auth {
			mode require_and_verify
			trust_pool file /path/to/ca.pem
		}
	}
	reverse_proxy ...
}
```
`require_and_verify` is the default when a `trust_pool` is set. `trusted_ca_cert_file` is the older name (not on the current page; use `trust_pool file`). To pin a specific leaf, use the `leaf` trust option (ASSUMED `trusted_leaf_cert_file`; verify).
Note: AOP only guards origin from non-Cloudflare traffic. Anthropic IPs still arrive through Cloudflare. Also, the origin port and path (container on TrueNAS) must be reachable from Cloudflare (443).

**API token permissions. PARTLY VERIFIED.** https://developers.cloudflare.com/fundamentals/api/reference/permissions/ lists zone permissions "DNS Write" (the dashboard says "Edit"), "Zone Read", and "Firewall Services Write/Edit" (the page doesn't say whether this covers custom rules or whether tokens can be scoped to one zone). From memory (ASSUMED, verify with the List permission groups endpoint): custom rules via the Rulesets API need `Zone > Zone WAF > Edit` (not "Firewall Services", which covers the legacy firewall rules), DNS needs `Zone > DNS > Edit`, and `Zone > Zone > Read` is needed to look up the zone id. Scope the token's "Zone Resources" to `Include > Specific zone > <zone>`, and add "Client IP Address Filtering" restrictions (the token's own source IP filter) if the caller is fixed. Skip rules need only the same WAF permission (assumed).

## Open / unverified
1. Exact client_id URL that claude.ai sends for custom connectors (hosted CIMD URL) and whether it sends RFC 8707 `resource`. Capture on a first connect.
2. Exact `core.subscribe` JSON-RPC params, the `{"$date"}` datetime format, and the alert level enum. Test on a disposable TrueNAS 25.10 VM.
3. Whether a custom privilege with only `ALERT_LIST_READ` + `APPS_READ`, bound to a non-root user's API key, can call `alert.list` and `app.query` (and whether `app.query` is gated by `APPS_READ` through `filterable_api_method`). Test in the KVM guest.
4. Period/schedule of `check_upgrade_alerts` (how quickly AppUpdate appears) and the image update check interval.
5. Removal version of `auth.login_with_api_key` (the doc text vs. the search snippet say 27 vs. 28); use `auth.login_ex` API_KEY_PLAIN regardless.
6. Cloudflare: whether skip rules can bypass anything useful on Free (Bot Fight Mode is not skippable), IP list support on Free, inline set limits, `starts_with` availability on Free, exact token permission names (Zone WAF Edit vs Firewall Services), and whether a token can be zone-scoped for those. Verify through the permission-groups API and a test zone.
7. AOP CA PEM URL and Caddy leaf-pinning option name.
8. go-webauthn v0.18 passkey API function names and `StreamableHTTPHandler` host/Origin allow-list option names (read docs/source before coding).
9. Fosite CIMD support (assumed absent). Egress IP list may change without notice; the IPv6 outbound range is unlisted as of today.

## Verified on a live TrueNAS 25.10.8 (read-only, 2026-12-12)
- `core.get_methods` roles: `app.query` accepts APPS_READ (also APPS_WRITE, READONLY_ADMIN, SHARING_ADMIN). `alert.list` accepts ALERT_LIST_READ (also ALERT_READ and above). Still to prove: that a key on a user holding only those roles is limited to them (design O2).
- `core.subscribe(event)` returns an ident. It is `authorization_required=False` and gated by `can_subscribe` (`service/core_service.py:718`). The param is the event name, e.g. `"alert.list"`.
- AlertLevel enum confirmed: INFO, NOTICE, WARNING, ERROR, CRITICAL, ALERT, EMERGENCY (`alert/base.py:213`).
- Datetimes arrive as `{"$date": <ms>}`.
- Update cadence: `docker.state.periodic_check` runs every 86400 s. It runs `catalog.sync`, which calls `app.check_upgrade_alerts`, and then `app.image.op.check_update` if `docker.config.enable_image_updates`. So app updates appear about once a day, plus manual refreshes.
