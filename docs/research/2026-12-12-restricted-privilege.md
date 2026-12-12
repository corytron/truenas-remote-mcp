# Restricted privilege on a real TrueNAS (issue #8, open item O2)

Date: 2026-12-12. Target: a disposable TrueNAS SCALE VM, version string `TrueNAS-25.10.8` (API versions listed up to v25.10.5), self-signed certificate pinned by SHA-256, endpoint `wss://<host>/api/current`. The real NAS was not touched.

## Setup (tools/contract-setup, admin login `truenas_admin`)
- `group.create` `mcp_reader_grp` (no SMB).
- `privilege.create` with `local_groups` = [that group's gid], `roles` = `ALERT_LIST_READ`, `APPS_READ`, `web_shell` false.
- `user.create` `mcp-reader`: shell `/usr/sbin/nologin`, password disabled, primary group = the group above.
- `api_key.create` for `mcp-reader` with `expires_at` = `{"$date": <ms>}` (30 days). The key was revoked at the end (`api_key.delete`).

## Results (test/contract, key of `mcp-reader`)
| Method | Result |
|---|---|
| `auth.login_ex` API_KEY_PLAIN | allowed (`SUCCESS`) |
| `alert.list` | allowed |
| `app.query` | allowed (empty list: the VM has no apps pool) |
| `core.subscribe("alert.list")` | allowed (returns the subscription id string) |
| `system.reboot` | refused |
| `alert.dismiss`, `alert.restore` | refused |
| `app.start`, `app.stop`, `app.upgrade` | refused |
| `user.query`, `pool.query`, `filesystem.listdir`, `api_key.query` | refused |

Every refusal is the same JSON-RPC error: `code -32001`, `message "Method call error"`, `data.error 13`, `data.errname "EACCES"`, `data.reason "[EACCES] Not authorized"` (plus a server traceback in `data.trace`, which the client must not surface). The authorization check runs before argument validation, so nonexistent targets were safe to use. The internal/truenas client (login, subscribe, list, `Apps`) synced and went live with this key.

O2 is proven for these methods. Not claimed: that no other method is reachable, only those tried.

## Wire shapes
`alert.list` entry fields: `id`, `uuid`, `source`, `klass`, `args` (object), `node`, `key` (JSON string), `datetime`, `last_occurrence`, `dismissed`, `mail` (null), `text` (template with `%(name)s`), `level`, `formatted` (string), `one_shot`. This matches `internal/truenas.Alert`; no surprises. Datetimes are `{"$date": <epoch milliseconds>}`. `id` equals `uuid`. Level seen: `CRITICAL`. `source` is `""` for one-shot alerts.

`core.subscribe("alert.list")` result is a bare string. Events arrive as notifications with no `id`:
- added: `{"method":"collection_update","params":{"msg":"added","collection":"alert.list","id":"<uuid>","fields":{<full alert, as above>}}}`
- removed: `{"method":"collection_update","params":{"msg":"removed","collection":"alert.list","id":"<uuid>"}}` (no `fields`).
Both were produced by an admin `alert.oneshot_create` / `alert.oneshot_delete` while the reader was subscribed. A `changed` event was not exercised.
