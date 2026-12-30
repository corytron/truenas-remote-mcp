# Changelog

Every release of truenas-remote-mcp, newest first, with what changed since
the one before it, written for the people who run it. A version X.Y is the
GitHub release tagged `vX.Y` (a prerelease for testers is `vX.Y-beta.N`) and
has its own codename, which every build of it keeps. `## Unreleased` collects
what the next release changes. The Release workflow writes each GitHub release
from the entry that matches its tag (`tools/changelog`, design §9.3).

## Unreleased

## 1.0 beta 17 (2026-12-30)

### Added
- `get_update_batch` shows how a set of app updates is going: every app with its state, totals, and the app updating now with TrueNAS's own percent and progress text. It can wait up to 50 s and answers as soon as the last app is done. Nothing to configure; it comes with app updates. Reconnect the connector in claude.ai if the new tool does not show up (#145).

### Changed
- Apps now update one at a time by default; it was three at a time. Parallel updates were slower per app, and one with a large image download failed on TrueNAS's 20-minute limit. The TrueNAS UI also updates one at a time. The server now waits up to 25 minutes for each update instead of 15, longer than that limit, so a slow one is not reported as `TIMEOUT` while the next starts beside it. To get the old behaviour back set `TRUENAS_MCP_UPDATE_CONCURRENCY` to `3`. If your app's settings already have this variable (the older install examples set it to `3`), your value still counts: set it to `1` to get the new default (#145).
- App updates start at once. A confirmed `update_app` no longer fetches every app's changelog first (about 20 s for 18 apps on a busy NAS), and it answers after at most about 20 s, instead of 80 s, with a `batch_id` to follow. The updates go on in the background as before (#145).
- The `update_app` preview is quick: it shows installed and new versions. Ask for the changelogs to get them too (`changelog: true`) (#145).
- `update_app` now says plainly that `RUNNING` and `QUEUED` are not failures, and how many apps really update at once: one at a time, or up to the number you set in `TRUENAS_MCP_UPDATE_CONCURRENCY` (#145).

## 1.0 beta 16 (2026-12-23)

Virtual machines: see why one stopped, and manage them. Four diagnosis tools (VMs, system logs, jobs, load), and VM control and hardware changes behind two new settings that are off by default. Upgrading alone turns nothing on: the new roles, settings and log mount are in the install guide.

### Added
- VM control and management, both off by default and each with its own consent checkbox (needs the `VM_DEVICE_WRITE` role): `TRUENAS_MCP_ENABLE_VM_CONTROL=true` adds `control_vm` (start, stop, restart, suspend, resume, power off, several VMs at once), and `TRUENAS_MCP_ENABLE_VM_MANAGE=true` adds `get_vm_options`, `edit_vm`, `edit_vm_device` (add, change or remove a disk, CD, NIC, display, PCI or USB device), `create_vm` (also cloning), `delete_vm` and `convert_vm_disk`. Every write previews first, refuses a disk that another VM uses, and destroying a disk needs the VM's name typed again; the display password is never shown or logged, and extra QEMU arguments cannot be set. See the install guide, Part 1 and Part 3 (#135).
- `list_vms` showed the size of a RAW disk image in bytes as `size_gib`; it now shows GiB (#135).
- Virtual machines: `list_vms` shows each VM with its state, autostart, resources and devices (display passwords, disk serials and extra QEMU argument text are never shown), `get_overview` gains a `vms` part (VMs per state, and VMs set to autostart that are not running), and the change feed reports a VM changing state within about a minute. Needs the `VM_DEVICE_READ` role; a key without it is told which role to add and nothing else is affected (#134).
- `get_system_logs` reads the kernel log, the system log or one VM's QEMU log, with the same filters and paging as `get_app_logs` plus `until`, so Claude can tell a crash (`reason=crashed`, a kernel segfault at the same moment) from a clean shutdown. It is off unless you set `TRUENAS_MCP_ENABLE_SYSTEM_LOGS=true`, has its own consent checkbox (`truenas:system:logs`: disconnect and reconnect once after enabling it), and for the kernel and system logs needs `/var/log` mounted read-only at `/host/log` plus `group_add: ["4"]` (see the install guide; both are commented out in the compose examples). The VM log needs no mount (#134).
- `list_jobs` lists the newest TrueNAS jobs for this key (for example to see that an app update is at "Created snapshot for upgrade" while the image downloads), and `get_system_load` gives mean and peak CPU, memory, load and per-interface and per-disk throughput (needs `REPORTING_READ`) (#134).

## 1.0 beta 15 (2026-12-15)

`get_overview` now shows up in claude.ai.

- `get_overview` now appears in claude.ai. claude.ai was leaving it out because two of its counts were maps; `alerts.counts` and `apps.by_state` are now lists of `{level, count}` and `{state, count}`. After upgrading, reconnect the connector in claude.ai (#129).

## 1.0 beta 14 (2026-12-15)

One call for "what is going on" (`get_overview`), log search across up to 100,000 lines with filters and paging, a smaller tool list, and clean errors instead of cut connections.

### Added
- `get_overview`: one call for "what is going on" (alerts, app updates, app states, system and certificates, pools, snapshot tasks, the last day's changes), read at the same time; a part that cannot be read is named in `errors` and the rest still answers (#124).
- `get_app_logs` reads up to 100,000 lines per app, with `contains`, `since` and `level` filters, `scanned` and `matched` counts, and paging with `skip` and `next_skip` past the 64 KiB answer cap. A read that ends early or loses lines says so per app (`incomplete`, `stop`, `dropped`); `skip` must be smaller than `lines` and is limited to 8 MiB of memory per call (#124).

### Changed
- A shorter tool list (about 9.4 KB of descriptions down to about 5.3 KB): the untrusted-data warning is in the server instructions once, which also point to `get_overview` first (#124).
- Every tool call is bounded to 85 s and answers `timeout` (for update and control, with a note that the job may still be running; check `list_apps`); a crash in a tool answers `internal` and is logged instead of cutting the connection. The `tool call` log line gains `bytes` (#124).
- A read that fails because the link to the NAS dropped mid-call waits for the reconnect and tries once more (#124).

### Fixed
- `last_sync` no longer looks a day old while the link is live: it now moves on every successful keepalive and applied alert event, and means "the alert mirror was last confirmed current" (#124).
- `get_app_logs` no longer cuts `lines` silently: values above the maximum say so with `lines_capped` (#124).

## 1.0 beta 13 (2026-12-14)

Faster answers: the connector hears the moment a job ends on the NAS, log reads and repeat stats calls return sooner, and every tool call is timed in the log.

### Changed
- Answers come back as soon as TrueNAS is done: the server now listens for finished app jobs instead of checking every 3 s (it still checks every 5 s as a backup), `get_app_logs` stops after half a second of silence instead of 2 s, and `get_app_stats` keeps its subscription warm for 5 minutes after a call so repeat calls answer at once. Every tool call is timed in the log (`tool call`), and the descriptions of `update_app`, `control_app` and `get_app_logs` now ask the client to put all named apps into one call (#119).

## 1.0 beta 12 (2026-12-14)

Parallel work on the NAS: restart or update several apps in one go, run side by side; faster status reads; logs from several apps at once, now with timestamps.

### Changed
- `get_app_logs` can read up to 10 apps in one call (`names`; `name` still works), all at the same time. A failing app gets its own `error` and the others are still read; `container` is for one app only; the 64 KiB cap is split evenly between the apps. The answer is now `{count, apps[...]}` (#113).
- `get_system_status`, `get_pools`, `get_disks` and the 15-minute health read now ask TrueNAS for their parts at the same time, so they answer sooner and one slow read no longer holds up the others. Their answers are unchanged (#113).
- `update_app` and `control_app` now take a list of apps (`names`, up to 25; `name` still works) and run different apps at the same time, with one preview and one confirmation for the set. Each app has its own result and its own error, an app already being updated or controlled is `busy` for that app only, and apps still going when the call answers show `RUNNING` or `QUEUED` and finish in the background. New settings `TRUENAS_MCP_UPDATE_CONCURRENCY` (default 3) and `TRUENAS_MCP_CONTROL_CONCURRENCY` (default 8) cap how many run at once (#112).

### Fixed
- `get_app_logs` now gives each line its time. TrueNAS sends times as `2026-12-14 06:36:13.200043+00:00`, which the server did not read, so every time was dropped (#110).

## 1.0 beta 11 (2026-12-14)

Clearer guidance for Claude: "restart" means redeploy, and app CPU percent is a share of the whole NAS.

### Fixed
- `control_app` now tells Claude that `redeploy` is how to restart an app, so "restart nextcloud" needs no extra question (#106).
- `get_app_stats` now tells Claude that CPU percent is a share of the whole NAS (all threads), so a busy app on a many-core NAS showing 1% is not mistaken for a wrong reading (#104).

## 1.0 beta 10 (2026-12-14)

The server is now listed in the official MCP Registry. Nothing changes for a running server.

### Fixed
- The MCP Registry listing now publishes. The registry refused the transport URL in `server.json` because it had no scheme (#100).

## 1.0 beta 9 (2026-12-14)

Release 2, "why is it broken, and fix it". Claude can read an app's recent logs, see each app's CPU and memory use, forecast when each pool will fill, and start, stop or redeploy an app after a preview. Logs and app control are each off until you turn them on, and each needs its own tick on the consent page.

### Added
- `control_app` starts, stops or redeploys one app you name, after a preview. It is off unless you set `TRUENAS_MCP_ENABLE_APP_CONTROL=true`, uses the `APPS_WRITE` role that app updates already need (no new role), and has its own checkbox on the consent page (`truenas:apps:control`), so disconnect and reconnect the connector once after enabling it. It never touches this server's own app; set `TRUENAS_MCP_SELF_APP` so a stopped copy is recognised too (#90).
- `get_app_logs` reads the newest log lines of one app, for "why is it failing?". It is off unless you set `TRUENAS_MCP_ENABLE_APP_LOGS=true`, needs only the `APPS_READ` role, and has its own checkbox on the consent page (`truenas:apps:logs`), so disconnect and reconnect the connector once after enabling it. Secret-looking values are hidden and the total is capped at 64 KiB, but log text does leave the NAS. The server's own app is refused (#88).
- Each release is published to the official MCP Registry as `io.github.corytron/truenas-remote-mcp`, so MCP directories and clients can find it (#92).
- New tool `get_app_stats`: one sample of each app's CPU, memory, network rates and disk I/O, or of one app by name. It needs only `APPS_READ`. `get_pools` now adds a growth forecast per pool (`days_to_80`, `days_to_90`, `days_to_full`) once a week of daily capacity samples exists (#89).

## 1.0 beta 8 (2026-12-14)

The disk list now shows which pool each disk belongs to.

### Fixed
- `get_disks` now reports each disk's pool. TrueNAS fills it in only when asked, and we weren't asking (#84).

## 1.0 beta 7 (2026-12-14)

The log now shows which client connected and how many tools it was sent, so a client showing an old tool list can be spotted.

### Added
- The log has an `mcp client` line for each connection and each tool-list request: the client, its scopes and how many tools it was sent. If Claude shows fewer tools than the log says it was sent, it is reading its own cached copy (#80).

## 1.0 beta 6 (2026-12-14)

Claude now understands the health changes beta 5 added, so it reports them instead of leaving them out.

### Fixed
- Claude is now told what `health_changed` entries mean, and that the first sync after a fresh start or an upgrade lists the current health facts as the starting state. Before this, Claude could leave health changes out of its answers (#76).

## 1.0 beta 5 (2026-12-14)

Claude's change feed now reports health changes too: a pool going degraded, a scrub finishing, a pool filling up, a failed snapshot task, a TrueNAS update, a reboot needed, a certificate expiring, or an app stopping or crashing.

### Added
- `get_changes` now reports health changes as `health_changed` entries: a pool's status, last scrub or capacity band (80% and 90%), a snapshot task starting or ceasing to fail, a TrueNAS update becoming available, a reboot becoming required, a certificate nearing expiry (30 days) or expiring, and an app changing state. The baseline lists the current facts under `health`. Health is polled every 15 minutes and needs the same read roles as the health tools; the first poll after upgrading reports every pool, snapshot task, certificate and app once. The server also keeps a daily pool capacity sample for later forecasts (#64).

## 1.0 beta 4 (2026-12-14)

Claude can now check your NAS's health (pools, disks, snapshot tasks, system updates and app state), turning on app updates now works with claude.ai, and the connector shows our icon.

### Added
- Claude can now check the health of your NAS: pools (capacity, device errors, last scrub), disks (model, size, temperature), snapshot tasks, system status (version, update available, reboot needed, certificate expiry) and installed apps (`get_pools`, `get_disks`, `get_snapshot_tasks`, `get_system_status`, `list_apps`). They are read-only and need seven optional read roles on the service account's privilege (Part 1 of the install guide); without a role only the tool that needs it says which one to add (#63).
- The server now tells MCP clients about its icon and serves the usual favicon files, so a client that shows connector icons can display our mark instead of a letter (#68).

### Fixed
- With app updates turned on, the approval page claude.ai opens now offers the "Update installed apps" checkbox. Before, claude.ai never got the option, so `update_app` always answered `insufficient_scope`. To pick it up, disconnect and reconnect the connector once, and tick the box (#65).

## 1.0 beta 3 (2026-12-13)

Claude can now update your out-of-date apps when you turn it on, the sign-in and approval pages have a new look with a setup QR in the log, and updates from this version on are checked to keep your passkey and connections.

### Added
- Stored data now carries a format version. Data from earlier releases is recognised and
  stamped on first start, a future release that changes the format migrates it on first start,
  and starting an older build on newer data is refused with a clear message instead of
  misreading it. Every change is now tested against an upgrade from the latest release (#55).
- `update_app` (opt-in): Claude can update an out-of-date app, after a preview, when
  `TRUENAS_MCP_ENABLE_APP_UPDATES=true`. It needs the new `truenas:apps:update` scope
  (reconnect the connector once and tick the new, unticked-by-default "Update installed
  apps" box on the consent page) and `APPS_WRITE` on the TrueNAS
  privilege, which TrueNAS also accepts for creating apps: an accepted risk, see the
  install guide. The server only ever calls `app.upgrade` and `app.pull_images`, one
  update at a time, each logged (#43).

### Security
- The sign-in pages' rate limiter can no longer be reset by an attacker with
  many addresses: when it is full it forgets only addresses that have fully
  recovered, and new addresses share one bucket meanwhile. A full limiter also
  no longer costs CPU on every new address (#45).
- Two refresh-token edge cases are closed: an old refresh token presented after a
  restart with the clock stepped back now revokes the connection instead of
  starting a second one, and a revoked connection's last refresh can no longer be
  replayed within its 10-second grace window (#50).

### Changed
- New look for the sign-in, approval and Connected apps pages, which now show the
  server version, whether the NAS is connected and whether app updates are on. The
  log adds a setup link and a QR code next to the one-time setup code: scan it with
  your phone to open the setup page with the code filled in (#54).
- The TrueNAS service account is renamed from `mcp-reader` to `truenas-mcp` (user,
  group and privilege), and `TRUENAS_MCP_NAS_USER` now defaults to `truenas-mcp`.
  Existing installs keep working if they set the variable; the install guide has
  the rename steps (#43).
- The install guide's passkey part is rewritten after the tester run. It explains the
  difference between the one-time setup code (typed into the server's page) and the
  passkey (saved by your device), how to add a real second passkey, and how
  signing in works later. Part 3 now points at the newest image tag and explains
  the web interface port. A new section covers setting up a scheduled Claude
  routine. Two troubleshooting rows and a glossary entry were added (#40).
- The install guide's Limits now says an alert that appears and clears within less than the poll interval (default 1 minute) may not be reported (#44).

### Fixed
- The install guide's Part 1 now matches TrueNAS 25.10, after the first tester run: the
  new user form (four Allow Access boxes, no Shell field), the privilege's Local
  Groups step with a check, and the API key made with one command in System > Shell,
  since the web forms cannot create a key for a non-administrator user. Two
  troubleshooting rows were added (#40).

## 1.0 beta 2 (2026-12-13)

The install can now be done entirely in the TrueNAS web interface, following the new install guide.

### Added
- An install guide, `docs/install.md`: the whole install in the TrueNAS web
  interface, without a shell, from the read-only user to connecting Claude,
  with both edge options (Cloudflare Tunnel or your own proxy), updating,
  uninstalling and a troubleshooting table. The README was rewritten (#31).

### Fixed
- The claude.ai connector can now connect (any claude.ai client_id is accepted, with its callback pinned), and generated key files no longer stop the app from starting on TrueNAS datasets with inherited ACL permissions (#35).

### Changed
- Installing no longer needs a shell: the app creates its own internal keys,
  accepts the TrueNAS API key as a setting, runs as TrueNAS's `apps` user, and
  shows the NAS certificate fingerprint in its log for you to check (#27).
- The repository now has a changelog, contributing and security pages, issue
  forms, and a CI split into named jobs; release notes are written from this
  file (#29).

## 1.0 beta 1 (2026-12-13)

The first prerelease: everything v1 is meant to do, for testing on one
TrueNAS SCALE 25.10 system. Nothing here has run for long yet.

### Added
- A remote MCP server for TrueNAS SCALE that Claude connectors, scheduled
  routines and Claude Code can reach over the internet. It talks to the
  TrueNAS API with a read-only key and reconnects by itself when the link
  drops (#3).
- Three read-only tools: `list_alerts` (every current alert, with its level
  ranked 1 to 7 and explained), `list_app_updates` (installed apps with a new
  catalog version or a newer container image) and `get_changes(cursor)` (only
  what is new or resolved since the last call, so a scheduled assistant
  messages you only when something changed). When TrueNAS cannot be reached,
  the tools say so instead of returning old data (#4, #6).
- OAuth 2.1 sign-in built in: client metadata documents, PKCE, rotating
  refresh tokens with reuse detection, and revoking a login from the owner
  page or the command line (#5).
- Passkey login for the owner, server-side sessions, a page listing and
  revoking sessions, and command-line recovery (`revoke --all`, passkey
  reset) (#5).
- A container image for amd64 and arm64 on GHCR, signed with cosign, with an
  SPDX SBOM and build provenance, and deploy templates for a TrueNAS custom
  app behind a reverse proxy (#7).
- A change tracker whose behaviour is also checked by a GPU Monte Carlo
  simulation against the Go implementation (#4).

### Security
- The restricted TrueNAS role was proved on a real TrueNAS 25.10: the API key
  can read alerts and apps and nothing else (#8).
- Alert and app text is treated as untrusted: markup and control characters
  are removed before it reaches the assistant (#6).
- Findings from the reviews of the TrueNAS client, the OAuth core and the
  passkey code were fixed before release (#13, #18, #22).
