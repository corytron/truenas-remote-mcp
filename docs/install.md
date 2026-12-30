# Installing and using truenas-remote-mcp

This guide takes you from a TrueNAS SCALE system and a domain name to Claude answering "what needs my attention on the NAS?" through a custom connector. Everything is done in web pages: the TrueNAS web interface, your edge provider's dashboard, the server's own sign-in page and claude.ai. You do not need to open a shell.

It is written for the version in the [latest release](https://github.com/corytron/truenas-remote-mcp/releases). The contract behind every statement here is [docs/design.md](design.md); section numbers in brackets (§4) point into it.

> **Important:** this is an independent personal project, offered as is, with no support obligation. It is in beta. Try it on a NAS whose alerts you can afford to have read by a cloud assistant, and keep the uninstall steps at hand.

A note on accuracy. The TrueNAS click paths come from the official TrueNAS SCALE 25.10 documentation. Where the documentation did not show a path or field, the step says so ("path from the 25.10 docs; not yet checked on a live system"). If your screen differs, please open an issue with what you saw.

Every name and address in this guide is a placeholder: `nas.example.net` and `192.0.2.8` stand for your NAS, `mcp.example.net` for the public name you give the server, and `198.51.100.10` for a VPS. Use your own values.

## Contents

- [1. Introduction](#1-introduction)
- [2. What you need](#2-what-you-need)
- [Part 1. The TrueNAS service user, privilege and API key](#part-1-the-truenas-service-user-privilege-and-api-key)
- [Part 2. The dataset](#part-2-the-dataset)
- [Part 3. Install the app via YAML](#part-3-install-the-app-via-yaml)
- [Part 4. First start and the NAS fingerprint](#part-4-first-start-and-the-nas-fingerprint)
- [Part 5. The edge: a public HTTPS address](#part-5-the-edge-a-public-https-address)
- [Part 6. Enrol your passkey](#part-6-enrol-your-passkey)
- [Part 7. Connect Claude](#part-7-connect-claude)
- [Part 8. Using it](#part-8-using-it)
- [Part 9. Sessions and revoking](#part-9-sessions-and-revoking)
- [10. Updating](#10-updating)
- [11. Uninstalling](#11-uninstalling)
- [12. Troubleshooting](#12-troubleshooting)
- [13. Things that look wrong but are not](#13-things-that-look-wrong-but-are-not)
- [14. Limits](#14-limits)
- [Glossary](#glossary)

## 1. Introduction

### What it does

truenas-remote-mcp is a small server that runs as an app on your TrueNAS SCALE system. It lets Claude read two things from the NAS, and, only if you turn it on, update apps:

- **Alerts:** every current TrueNAS alert (the bell icon in the TrueNAS toolbar), with its level explained in plain words.
- **App updates:** every installed app that has a new catalog version or a newer container image.
- **Reading app logs (optional, off by default):** with `TRUENAS_MCP_ENABLE_APP_LOGS` set to `true`, Claude can read the newest log lines of an app when you ask (Part 8). It needs no new TrueNAS role: `APPS_READ` is enough.
- **Starting, stopping and redeploying apps (optional, off by default):** with `TRUENAS_MCP_ENABLE_APP_CONTROL` set to `true`, Claude can start, stop or redeploy an app you name, after showing a preview (Part 8). It needs the `APPS_WRITE` role, the same one app updates need.
- **Updating apps (optional, off by default):** with `TRUENAS_MCP_ENABLE_APP_UPDATES` set to `true`, Claude can update an out-of-date app when you ask (Part 8).

It also keeps a **change feed**, so a scheduled Claude task can ask "what changed since last time?" and tell you only about new or resolved items.

It speaks **MCP** (Model Context Protocol, the standard way an assistant such as Claude calls tools on another system). Unlike most TrueNAS MCP servers, which run on your own computer, this one is a **remote** MCP server: claude.ai's servers reach it over the internet. That is why it has its own sign-in with a **passkey** (a login stored on your phone, laptop or security key, unlocked by your fingerprint, face or PIN; there is no password to steal).

### What Claude can and cannot do

The server logs in to TrueNAS as a dedicated user, `truenas-mcp`, with two permissions: "read alerts", and either "read apps" or "write apps" (§4). It reads alerts and app updates, and, when you turn app updates on, it can update apps. With "read apps" only, Claude can only read. Even if the server or the connector were misused, that user cannot:

- change, dismiss or clear an alert
- read files, shares, pools, users, or any other setting
- open a shell

With "read apps" it also cannot start, stop, update or delete an app.

> **Important:** "write apps" (`APPS_WRITE`) is the narrowest TrueNAS role that allows app updates, and TrueNAS also accepts it for installing new apps. An app can mount any folder and run privileged, so anyone who stole the key could take full control of the NAS. The server's own code only ever calls the two update methods (D27), but the key itself is that powerful, and it sits in an internet-facing container. Turn app updates on only if you accept that risk; otherwise grant "read apps" and leave them off.

Claude never sees the TrueNAS API key, and the tokens Claude holds are never passed to TrueNAS.

### How a request travels

```
Claude (Anthropic's servers, fixed outbound addresses)
   │  HTTPS to https://mcp.example.net/mcp
   ▼
Edge: Cloudflare Tunnel (Part 5 A) or your own reverse proxy (Part 5 B)
   │  the API paths are accepted only from Anthropic's addresses
   ▼
truenas-remote-mcp app on the NAS (port 8920 → container port 8080)
   │  checks Claude's token; you approved it once with your passkey
   ▼
TrueNAS API  wss://192.0.2.8/api/current
      logged in as truenas-mcp: reads alerts and apps; updates apps only if you turned that on
```

Your own browser takes the same route when you sign in with your passkey, to approve Claude (Part 7) or to see and revoke connections (Part 9).

## 2. What you need

- **TrueNAS SCALE 25.10 or later.** The restricted permissions were proven on 25.10.8 (`docs/research/2026-12-12-restricted-privilege.md`). Earlier versions are not supported: their API and roles differ.
- **Administrator access to the TrueNAS web interface.**
- **A pool with room for a small dataset** (the server stores a few megabytes).
- **A domain name you control**, for example `example.net`, so the server can have a public name such as `mcp.example.net`. A passkey is tied to that name, so choose it once and keep it.
- **An edge**: something that gives the server a public HTTPS address. Either:
  - **A) a free Cloudflare account** with your domain on Cloudflare (recommended for most people; no VPS, no open ports at home), or
  - **B) your own reverse proxy** (Caddy, nginx or Traefik) on a VPS or router with a public address and a certificate.
- **A device that can hold a passkey**: a phone (iOS 16 or Android 9 and later), a laptop with Touch ID, Windows Hello or a password manager that stores passkeys, or a hardware security key. A **passkey** is a login your device creates and keeps for one website; you unlock it with your face, fingerprint or screen lock. There is no password to type. See [Part 6](#part-6-enrol-your-passkey) for how it works here.
- **A claude.ai plan that allows custom connectors.** Anthropic's help article ["Getting started with custom connectors using remote MCP"](https://support.claude.com/en/articles/11175166-getting-started-with-custom-connectors-using-remote-mcp) lists the plans.
- **Time:** about an hour the first time, most of it in Part 5.

You do **not** need SSH, Docker on your computer, or any file editing. Everything is done in the TrueNAS web interface, including one command typed into its built-in **System > Shell** page (Part 1, Step 3), because the TrueNAS forms cannot create an API key for a non-administrator user.

## Part 1. The TrueNAS service user, privilege and API key

The server logs in to TrueNAS with an **API key** (a long random string that acts as a login for programs) belonging to a user that can do almost nothing else. You create three things: the user `truenas-mcp`, a **privilege** (a TrueNAS permission set given to a group) with a short list of **roles** (named permissions inside TrueNAS), and the key.

First decide whether Claude may **update apps** (Part 8, `update_app`):

- **No (read only):** the core roles are `ALERT_LIST_READ` and `APPS_READ`.
- **Yes:** the core roles are `ALERT_LIST_READ` and `APPS_WRITE`, and in Part 3 you set `TRUENAS_MCP_ENABLE_APP_UPDATES` to `true`.
- **Starting, stopping and redeploying apps** (`control_app`, Part 8) needs no new role: it uses the same `APPS_WRITE`. If you leave app updates off but turn app control on, the privilege still needs `APPS_WRITE` instead of `APPS_READ`, with the same warning below.

Then decide whether Claude may also read **health** (pools, disks, snapshot tasks, system status). We recommend these seven read-only roles: `POOL_READ`, `DISK_READ`, `REPORTING_READ`, `SNAPSHOT_TASK_READ`, `SYSTEM_UPDATE_READ`, `SYSTEM_GENERAL_READ` and `CERTIFICATE_READ`. Each is optional: leave one out and only the tool that needs it (`get_pools`, `get_disks`, `get_snapshot_tasks` or `get_system_status`) answers "add the role to the service account's privilege". `list_apps` and `get_app_stats` need only `APPS_READ`.

To let Claude look at **virtual machines** (`list_vms`, and the VM part of `get_overview` and of the change feed, so a VM that stops is reported within about a minute) add `VM_DEVICE_READ`; it also covers a VM's log. Without it those tools answer "add the VM_DEVICE_READ role" and nothing else breaks. `get_system_logs` for the kernel and system logs additionally reads the NAS timezone with `SYSTEM_GENERAL_READ` (or set `TZ` for the server), and `get_system_load` uses `REPORTING_READ`. `list_jobs` needs no role (TrueNAS shows the key only its own jobs).

To let Claude **change virtual machines**, add the role `VM_DEVICE_WRITE` (it includes `VM_DEVICE_READ`) and turn on one or both flags in Part 3: `TRUENAS_MCP_ENABLE_VM_CONTROL` (`control_vm`: start, stop, restart, suspend, resume, power off) and `TRUENAS_MCP_ENABLE_VM_MANAGE` (`get_vm_options`, `edit_vm`, `edit_vm_device`, `create_vm`, `delete_vm`, `convert_vm_disk`). Either flag needs the role. `get_vm_options`, the disk sizes in previews and `convert_vm_disk` also read the choice lists and zvol sizes; if a preview lacks them, add `DATASET_READ`. **What this lets the key do:** whoever holds the role can edit, remove and destroy any VM and its disks on the NAS, and the role also covers VM devices the server never touches. The server calls only the VM methods listed in design §4 and never sends QEMU arguments or force flags, but choose this only if you accept that the key is held by an internet-facing container. Each tool previews first; destroying a disk (`delete_vm` with `delete_disks`, or a device removed with `delete_storage`) also needs the VM's name typed again. Both flags are off by default, and each has its own tick box on the consent page: after you turn a flag on, disconnect and reconnect the connector in Claude to tick the new permission.

> **Important:** `APPS_WRITE` also allows creating apps, which amounts to full control of the NAS, held by a key in an internet-facing container (see "What Claude can and cannot do" above, and D27). The server only calls the update methods, but choose it only if you accept that risk. You can switch later: edit the privilege's roles and the YAML flag.

### Step 1: create the user

1. Open the TrueNAS web interface and go to **Credentials > Users**, then click **Add**.
2. In **Username**, type `truenas-mcp`.
3. Under **Allow Access** there are four checkboxes: **SMB Access**, **TrueNAS Access**, **Shell Access** and **SSH Access**. **Clear all four.** SMB Access is ticked by default; clear it first.
4. Under **Authentication**, tick **Disable Password**. (It is greyed out while SMB Access is ticked.)
5. Under **Additional Details**:
   - **Full Name:** something like `Service account for truenas-remote-mcp`.
   - **Groups:** leave the default, which creates a new primary group with the same name. It then shows as `Primary Group: truenas-mcp`.
   - **Home Directory:** leave `/var/empty`.

   There is no Shell field in this form: with **Shell Access** cleared, the user gets no login shell (`nologin`).
6. Click **Save**.

You should now see `truenas-mcp` in the users list. If you open it again with **Edit**, the form shows all four **Allow Access** boxes cleared, **Disable Password** ticked, `Primary Group: truenas-mcp` and `/var/empty`.

> **Important:** do not tick **TrueNAS Access**. It forces one of the built-in administrator roles (even "Readonly Admin" can read every setting). The two narrow roles come from the privilege in Step 2.

*Checked on a live TrueNAS 25.10 system by a tester.*

<!-- screenshot: Edit User with all four Allow Access boxes cleared and Disable Password ticked -->

### Step 2: create the privilege

1. Go to **Credentials > Groups** and click the **Privileges** button, then **Add**. The **New Privilege** screen opens.
2. **Name:** `truenas-mcp`. (It cannot be changed later.)
3. **Local Groups:** choose `truenas-mcp`. **Do not skip this:** a privilege with no group gives nobody anything, and Step 3 then fails.
4. **Roles:** choose `ALERT_LIST_READ`, and `APPS_READ` (read only) or `APPS_WRITE` (app updates, see the choice above), plus the seven health roles if you want them: `POOL_READ`, `DISK_READ`, `REPORTING_READ`, `SNAPSHOT_TASK_READ`, `SYSTEM_UPDATE_READ`, `SYSTEM_GENERAL_READ` and `CERTIFICATE_READ`. Nothing else.
5. Leave **Web Shell Access** cleared.
6. Click **Save**.

You should now see `truenas-mcp` in the privileges list, with the group `truenas-mcp` and the roles you chose. If the group column is empty, click **Edit** on the row, add `truenas-mcp` under **Local Groups**, and save again.

> **Important:** never pick **Readonly Admin** (`READONLY_ADMIN`), alone or with the others: it bundles every read role, API keys and file data included. Do not add any other role either. `APPS_WRITE` already includes `APPS_READ`; do not add both.

*Checked on a live TrueNAS 25.10 system by a tester: the **Roles** list offers both roles.*

<!-- screenshot: New Privilege with Local Groups truenas-mcp and the roles selected -->

### Step 3: create the API key (in the web shell)

The TrueNAS web interface cannot make this key: **My API Keys > Add** offers only administrator users in its **Username** list, and `truenas-mcp` is not one. You create it with one command in the shell that is built into the web interface. No SSH is needed.

1. Go to **System > Shell**. A terminal opens in the browser, logged in as your administrator.
2. Paste this as one line and press Enter. It creates the key for `truenas-mcp`, expiring in two years (D6), and prints only the key:

   ```
   midclt call api_key.create "{\"name\": \"truenas-remote-mcp\", \"username\": \"truenas-mcp\", \"expires_at\": {\"\$date\": $(( ($(date +%s) + 730*86400) * 1000 ))}}" | jq -r .key
   ```

You should see one line: a number, a dash and a long random string, such as `2-AbCd…`. That is the API key.

> **Important:** TrueNAS shows the key **only once**. Copy it now and keep it somewhere safe for Part 3 (a password manager is ideal). If you lose it, run the command again with another name (for example `truenas-remote-mcp-2`), put the new key in the app (Part 3, "Changing a value later"), and delete the old key under **My API Keys** or with `midclt call api_key.delete <id>`.

If you see `[EINVAL] api_key_create: User lacks privilege role membership.` instead, the privilege from Step 2 has no group: fix **Local Groups** as described there, then run the command again.

To check, run `midclt call api_key.query '[["username", "=", "truenas-mcp"]]' | jq -c '.[] | {id, name, expires_at}'`. You should see one entry named `truenas-remote-mcp`.

*Checked on a live TrueNAS 25.10 system by a tester.*

### Alternative: create the user and privilege in the web shell

Use this instead of Steps 1 and 2 if you prefer commands, or if a form does not behave as described. Type each command on one line in **System > Shell**, then do Step 3.

1. Create the group:

   ```
   midclt call group.create '{"name": "truenas-mcp", "smb": false}'
   ```

   You should see a single number (the group's database id).
2. Read the group's two numbers:

   ```
   midclt call group.query '[["name", "=", "truenas-mcp"]]' '{"get": true, "select": ["id", "gid"]}'
   ```

   You should see something like `{"id": 45, "gid": 3001}`. Below, `ID` means the first number and `GID` the second.
3. Create the privilege, with the group's **GID** (here `3001`). For app updates, write `APPS_WRITE` instead of `APPS_READ`:

   ```
   midclt call privilege.create '{"name": "truenas-mcp", "local_groups": [3001], "ds_groups": [], "roles": ["ALERT_LIST_READ", "APPS_READ", "POOL_READ", "DISK_READ", "REPORTING_READ", "SNAPSHOT_TASK_READ", "SYSTEM_UPDATE_READ", "SYSTEM_GENERAL_READ", "CERTIFICATE_READ"], "web_shell": false}'
   ```

   The last seven roles are the optional health roles; drop any you do not want.

   You should see a JSON object with `"name": "truenas-mcp"` and the roles you gave.
4. Create the user, with the group's **ID** (here `45`):

   ```
   midclt call user.create '{"username": "truenas-mcp", "full_name": "Service account for truenas-remote-mcp", "group_create": false, "group": 45, "groups": [], "password_disabled": true, "shell": "/usr/sbin/nologin", "smb": false, "home": "/var/empty", "ssh_password_enabled": false}'
   ```

   You should see a JSON object with `"username": "truenas-mcp"`.

*Payloads as used on live 25.10 systems (the project's contract tests and the author's own NAS).*

## Part 2. The dataset

The server keeps its state (connected clients, your passkey, the change feed, and two internal keys it generates) in one folder. On TrueNAS that folder is a **dataset** (a ZFS filesystem you create in the UI). The **Apps** preset gives TrueNAS's built-in `apps` user (number 568) the right to write there; the app runs as that user.

1. Go to **Datasets**, select the parent dataset you keep app data under (for example `tank/apps`; create it with the **Apps** preset too if it does not exist), and click **Add Dataset**.
2. **Name:** `truenas-remote-mcp`.
3. **Dataset Preset:** **Apps**.
4. Click **Save**.

You should now see `truenas-remote-mcp` under the parent in the dataset tree. Its path is `/mnt/` followed by the pool and dataset names, for example `/mnt/tank/apps/truenas-remote-mcp`. Note it for Part 3.

> **Important:** the name and preset cannot be changed after **Save**. If the parent was created with the **Generic** preset, the TrueNAS apps documentation warns that app datasets under it can get permission problems; see [Troubleshooting](#12-troubleshooting) if the app reports `permission denied`.

*Path from the 25.10 docs (Adding and Managing Datasets).*

## Part 3. Install the app via YAML

TrueNAS installs "custom apps" from a **Docker Compose YAML** file (a text description of the container: its image, settings and storage). You paste the one below and change the marked values.

### Step 1: pick the release

Open the [Releases page](https://github.com/corytron/truenas-remote-mcp/releases) and note, for the release you want:

- the **version tag**, for example `v1.0-beta.1`
- the **image digest**, a `sha256:` followed by 64 hexadecimal characters, printed in the release notes

The digest is a fingerprint of the exact image. Pinning both means TrueNAS can never be handed a different image under the same name (D15). Checking the signature is optional; see [Updating](#10-updating).

### Step 2: paste the YAML

1. Go to **Apps > Discover Apps**. On the **Custom App** entry, click the **⋮** (three-dot) icon and choose **Install via YAML**. The **Add Custom App** screen opens.
2. **Name:** `truenas-remote-mcp` (lower-case letters, digits and hyphens).
3. In **Custom Config**, paste the YAML below and change every line marked `CHANGE ME` (the table after it explains each one).
4. Click **Save**.

```yaml
services:
  mcp:
    # CHANGE ME: version tag and digest from the release notes
    image: ghcr.io/corytron/truenas-remote-mcp:v1.0-beta.2   # CHANGE ME: the newest tag from the Releases page
    user: "568:568"
    # Only for get_system_logs sources kernel and system (Part 8): the group that owns the NAS's log files.
    # group_add: ["4"]
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 100
    mem_limit: 128m
    cpus: 0.5
    stop_grace_period: 15s
    tmpfs:
      - /tmp:size=16m,mode=1777
    ports:
      # CHANGE ME: your NAS address, the one the edge reaches
      - "192.0.2.8:8920:8080"
    environment:
      # CHANGE ME: the public address, https and no path
      TRUENAS_MCP_PUBLIC_URL: "https://mcp.example.net"
      # CHANGE ME: your NAS address
      TRUENAS_MCP_NAS_URL: "wss://192.0.2.8/api/current"
      # Leave empty for the first start (Part 4)
      TRUENAS_MCP_NAS_FINGERPRINT: ""
      TRUENAS_MCP_NAS_USER: "truenas-mcp"
      # CHANGE ME: the API key from Part 1, Step 3
      TRUENAS_MCP_NAS_API_KEY: "paste-the-64-character-key-here"
      # Leave both empty until Part 5 tells you what to put here
      TRUENAS_MCP_TRUSTED_PROXY_HEADER: ""
      TRUENAS_MCP_TRUSTED_PROXY_CIDRS: ""
      TRUENAS_MCP_LOG_LEVEL: "info"
      # "true" lets Claude update apps (needs APPS_WRITE, Part 1); leave "false" otherwise
      TRUENAS_MCP_ENABLE_APP_UPDATES: "false"
      # "true" lets Claude read recent app logs (needs only APPS_READ, no new role); leave "false" otherwise
      TRUENAS_MCP_ENABLE_APP_LOGS: "false"
      # "true" lets Claude start, stop and redeploy apps (needs APPS_WRITE, no new role); leave "false" otherwise
      TRUENAS_MCP_ENABLE_APP_CONTROL: "false"
      # The name of this server's own app; control_app and get_app_logs always refuse it
      TRUENAS_MCP_SELF_APP: ""
      # "true" lets Claude read the NAS's kernel and system logs and a VM's log (VM_DEVICE_READ for VMs); leave "false" otherwise
      TRUENAS_MCP_ENABLE_SYSTEM_LOGS: "false"
      # "true" lets Claude start, stop and restart VMs (control_vm), or create, change and delete them (the VM tools); needs VM_DEVICE_WRITE
      TRUENAS_MCP_ENABLE_VM_CONTROL: "false"
      TRUENAS_MCP_ENABLE_VM_MANAGE: "false"
      # How many apps update at once, and how many start, stop or redeploy at once (1 to 16)
      TRUENAS_MCP_UPDATE_CONCURRENCY: "1"
      TRUENAS_MCP_CONTROL_CONCURRENCY: "8"
    volumes:
      # CHANGE ME: the dataset path from Part 2
      - /mnt/tank/apps/truenas-remote-mcp:/data
      # Only for get_system_logs sources kernel and system: the NAS's logs, read only (with group_add above)
      # - /var/log:/host/log:ro
    networks: [mcp]
networks:
  mcp:
    driver: bridge
```

| Value | What to put | Why |
|---|---|---|
| `image` | `ghcr.io/corytron/truenas-remote-mcp:<tag>`, with the **newest** tag from the [Releases](https://github.com/corytron/truenas-remote-mcp/releases) page. Optionally add `@<digest>` from the same release notes to pin the exact signed image (D15). | Tags are never moved, so the tag alone always gets the same image; the digest is a stricter pin. **Do not use an older tag than the guide was written for:** builds before `v1.0-beta.2` cannot be installed this way and stop at once without a log. |
| `ports` | `<NAS address>:8920:8080`, for example `192.0.2.8:8920:8080` | Publishes the server on port 8920 of that NAS address only. With Cloudflare Tunnel running on the same NAS (Part 5 A) use the NAS's LAN address; with a VPN to a VPS (Part 5 B), the NAS address on that VPN. Avoid `0.0.0.0` (every address). |
| `TRUENAS_MCP_PUBLIC_URL` | `https://` plus the public name, nothing after it | The address Claude and your browser use. It is the OAuth issuer and the passkey's site name: changing it later means enrolling a new passkey and reconnecting Claude. |
| `TRUENAS_MCP_NAS_URL` | `wss://<NAS address>/api/current` | Where the server reaches the TrueNAS API. An IP address is fine: the certificate is checked by its fingerprint (Part 4), not by name. If your web interface uses a port other than 443, add it: `wss://192.0.2.8:8443/api/current`. To check: **System > General Settings**, **GUI** card, **Web Interface HTTPS Port**. It is often moved when another app (such as a reverse proxy) uses 443. |
| `TRUENAS_MCP_NAS_FINGERPRINT` | empty for now | Filled in Part 4. |
| `TRUENAS_MCP_NAS_USER` | `truenas-mcp` | The user from Part 1. |
| `TRUENAS_MCP_ENABLE_APP_UPDATES` | `false` | `true` turns on `update_app` (Part 8). Needs `APPS_WRITE` on the privilege (Part 1). The log says at start whether app updates are enabled. |
| `TRUENAS_MCP_ENABLE_APP_LOGS` | `false` | `true` turns on `get_app_logs` (Part 8). Needs only `APPS_READ`; no new role. Log text leaves the NAS, with secret-looking values hidden. The log says at start whether app logs are enabled. |
| `TRUENAS_MCP_ENABLE_APP_CONTROL` | `false` | `true` turns on `control_app` (Part 8). Needs `APPS_WRITE` (the role app updates use); no new role. The log says at start whether app control is enabled. |
| `TRUENAS_MCP_ENABLE_VM_CONTROL` | `false` | `true` turns on `control_vm` (Part 8) and its own consent checkbox. Needs `VM_DEVICE_WRITE` (Part 1). The log says at start whether it is enabled. |
| `TRUENAS_MCP_ENABLE_VM_MANAGE` | `false` | `true` turns on `get_vm_options`, `edit_vm`, `edit_vm_device`, `create_vm`, `delete_vm` and `convert_vm_disk` (Part 8) and their own consent checkbox. Needs `VM_DEVICE_WRITE` (Part 1). |
| `TRUENAS_MCP_ENABLE_SYSTEM_LOGS` | `false` | `true` turns on `get_system_logs` (Part 8) and its own consent checkbox. A VM's log needs `VM_DEVICE_READ` (Part 1). The kernel and system logs also need the `/var/log` mount and `group_add: ["4"]` shown in the YAML (uncomment both): group 4 (`adm`) owns those files, and the directory is mounted, not the files, because rotation replaces them. The mount lets the process read every file there, `auth.log` included; the server opens only `kern.log` and `syslog` (and their `.1` rotation), by name, never through a symlink. Without the mount the server starts and says so once in its log; the VM log still works. Log text leaves the NAS, with secret-looking values hidden. |
| `TRUENAS_MCP_HOST_LOG_DIR` | `/host/log` | Where the NAS's `/var/log` is mounted inside the container. Add it under `environment:` only if you mount it somewhere else. |
| `TRUENAS_MCP_SELF_APP` | empty | The name of this server's own app. `get_app_logs` and `control_app` always refuse an app running this server's image. **Set this when you enable app control:** a stopped app has no container, so without it the server cannot recognise its own stopped app. Set it also if you run a copy under another image. |
| `TRUENAS_MCP_UPDATE_CONCURRENCY` | `1` | How many apps `update_app` updates at the same time, 1 to 16. One at a time is what the TrueNAS UI does too: updates that run together share the download, and a large image can then hit TrueNAS's 20-minute limit and fail. Apps beyond the limit queue for a free slot. A value outside 1 to 16 stops the server at start. |
| `TRUENAS_MCP_CONTROL_CONCURRENCY` | `8` | How many apps `control_app` starts, stops or redeploys at the same time, 1 to 16. Apps beyond the limit queue. A value outside 1 to 16 stops the server at start. |
| `TRUENAS_MCP_NAS_API_KEY` | the key from Part 1, Step 3 | Stored in the app's configuration, which only TrueNAS administrators can see. The server never logs it and removes it from its environment once read. |
| `TRUENAS_MCP_TRUSTED_PROXY_HEADER`, `TRUENAS_MCP_TRUSTED_PROXY_CIDRS` | empty for now | Filled in Part 5. |
| `volumes` | `<dataset path>:/data` | The dataset from Part 2. |

Optional lines you can add under `environment:` (§7): `TRUENAS_MCP_CLIENT_IDS` (extra OAuth client_id addresses, comma separated, for MCP clients other than claude.ai and Claude Code, which are built in), `TRUENAS_MCP_POLL_INTERVAL` (default `1m`), and `TRUENAS_MCP_NAS_API_KEY_FILE`, `TRUENAS_MCP_CURSOR_KEY_FILE`, `TRUENAS_MCP_SESSION_KEY_FILE` (secrets from files instead; not needed for a UI install).

Leave the other lines as they are: they lock the container down (read-only filesystem, no Linux capabilities, a 128 MB memory cap, its own network; §7).

You should now see `truenas-remote-mcp` under **Apps > Installed**, first `Deploying`, then `Running` within a minute or two (the image is pulled first).

*Path from the 25.10 docs (Install Custom App screens); the ⋮ menu's position on the Custom App entry is from the UI reference page.*

<!-- screenshot: Add Custom App with the YAML pasted -->

### Changing a value later

Every later change in this guide is made the same way:

1. Go to **Apps > Installed** and click the `truenas-remote-mcp` row.
2. In **Application Info**, click **Edit**. For an app installed from YAML the YAML editor opens.
3. Change the value and click **Update** (or **Save**).

The app restarts with the new settings. *For apps installed from YAML, the 25.10 docs describe the YAML editor for converted apps; not yet checked on a live system for an app installed via YAML.*

### Reading the app's log

Several steps ask you to read the log:

1. Go to **Apps > Installed** and click the `truenas-remote-mcp` row.
2. In the **Workloads** card, click the **Logs** icon next to the `mcp` container.
3. In the **Container Logs** window, click **Connect** (keep the default options).

Most lines are JSON (`{"time":…,"level":"INFO","msg":"listening",…}`); the one-time setup code (Part 6) is a plain line. *Path from the apps.truenas.com docs; the options under Logs Details are not documented.*

## Part 4. First start and the NAS fingerprint

The server connects to TrueNAS over an encrypted connection and must be sure it is talking to **your** NAS. TrueNAS's web certificate is usually self-signed (made by the NAS itself, not by a public authority), so the server does not trust it by name. Instead you give it the certificate's **SHA-256 fingerprint** (a 64-character code unique to that certificate). On the first start, with the fingerprint empty, the server only reads the certificate, shows you the fingerprint, and sends nothing: no key, no request (§4, D25).

### Step 1: read the fingerprint from the log

Open the log ([Reading the app's log](#reading-the-apps-log)). Within a few seconds of the start you should see:

- `"msg":"listening"` with `"resource":"https://mcp.example.net/mcp"`
- a `WARN` line: `NAS certificate SHA-256 is AB:CD:…:EF — verify it, then set TRUENAS_MCP_NAS_FINGERPRINT`, with `"subject"` and `"expires"` fields
- a `WARN` line `passkey: no passkey enrolled; a one-time setup code was written to stderr`, and the code itself (you need it in Part 6, not now)

The fingerprint line repeats every 5 minutes until you set it.

### Step 2: check it against your NAS

Do not copy the fingerprint blindly: compare it with what your browser sees when it opens the TrueNAS web interface directly on your home network. The TrueNAS UI does not display certificate fingerprints, but every browser does:

- **Chrome or Edge:** open `https://192.0.2.8` (your NAS address, the same one as in `TRUENAS_MCP_NAS_URL`). Click the icon left of the address (it may say **Not secure**) > **Certificate details** (or **Connection is secure > Certificate is valid**). On the **General** or **Details** tab, find **SHA-256 Fingerprint**.
- **Firefox:** click the padlock > **Connection not secure** (or **Connection secure**) > **More information** > **View Certificate**, then **Fingerprints > SHA-256**.
- **Safari:** click the padlock > **Show Certificate**, expand **Details**, and find **SHA-256** under **Fingerprints**.

Browsers group the characters differently (colons, spaces, lower case); compare the characters themselves. They must be identical. The `subject` in the log should also name your NAS's certificate (TrueNAS's default certificate is called `truenas_default` under **System > General Settings > GUI > GUI SSL Certificate**).

> **Important:** if they differ, do not continue. Something between the app and the NAS presents a different certificate: check that `TRUENAS_MCP_NAS_URL` and the browser use the same address, and that you are on your home network, not a remote proxy.

### Step 3: paste it and restart

1. Edit the app ([Changing a value later](#changing-a-value-later)).
2. Set `TRUENAS_MCP_NAS_FINGERPRINT: "AB:CD:…:EF"` (the whole value from the log; with or without colons, upper or lower case).
3. Click **Update**.

You should now see, in the new log, no `NAS certificate SHA-256` line, and no `truenas session ended` warnings. Claude's tools will report `reachable: true` once you connect in Part 7.

> **Important:** if TrueNAS's web certificate is ever replaced (renewed, imported, or switched to another), the pin no longer matches and the log shows `truenas: certificate fingerprint does not match the pin`. Clear the fingerprint, restart, and repeat this part.

## Part 5. The edge: a public HTTPS address

Claude's servers must reach the app at `https://mcp.example.net` with a valid certificate. The **edge** is whatever provides that. It also does two jobs for safety (§2):

- **Limits the API paths to Anthropic's addresses.** The paths Claude's servers call are refused from anywhere else. Your browser's pages stay open to the world, protected by your passkey and rate limits.
- **Tells the app who the real visitor is.** The app sees every connection coming from the edge. The edge adds a header with the visitor's address; you tell the app which header (`TRUENAS_MCP_TRUSTED_PROXY_HEADER`) and from which address to believe it (`TRUENAS_MCP_TRUSTED_PROXY_CIDRS`). Without this, the per-visitor limit on sign-in attempts treats everyone as one visitor.

The paths:

| Kind | Paths | Who calls them | Rule at the edge |
|---|---|---|---|
| API | `/mcp`, `/token`, `/revoke`, `/.well-known/oauth-protected-resource` (and below it), `/.well-known/oauth-authorization-server` | Claude's servers | allow only Anthropic's outbound addresses; block everything else |
| Owner pages | `/authorize`, `/login/…`, `/consent`, `/sessions…` | your browser | open |
| Health | `/healthz` | the container's own health check | do not publish; block at the edge |

**Anthropic's outbound addresses** are published on [platform.claude.com/docs/en/api/ip-addresses](https://platform.claude.com/docs/en/api/ip-addresses), under the outbound section (addresses Anthropic uses to connect to your systems, "for example, tool calls to your MCP server"). On 2026-12-13 they were:

```
160.79.104.0/21
153.61.208.0/20
```

> **Important:** check that page for changes before you set this up, and again whenever Claude suddenly cannot reach the server (D18). The page says the addresses "don't change without notice", not that they never change. Use the **outbound** list; the inbound list is for a different purpose. These addresses are shared by every Anthropic customer, so they are a filter, not a login: the OAuth tokens and your passkey are the real protection.

Pick one path:

- **A) Cloudflare Tunnel.** Recommended for most people: free, no port opened on your router, no VPS. *Written from Cloudflare's and TrueNAS's documentation; the author has not run this path.*
- **B) Your own reverse proxy.** For people who already run Caddy, nginx or Traefik on a VPS or router. *This is what the author runs (Cloudflare in front of Caddy on a VPS, joined to the NAS by WireGuard).*

### Path A: Cloudflare Tunnel

A **Cloudflare Tunnel** is an outbound connection from a small program, `cloudflared`, on your network to Cloudflare. Cloudflare receives the visitors at `mcp.example.net` and passes them down the tunnel. Your domain must use Cloudflare's name servers.

#### A1. Create the tunnel

1. In the Cloudflare dashboard, go to **Networking > Tunnels** and click **Create a tunnel**. Choose the **Cloudflared** type if asked.
2. Name it `truenas-remote-mcp` and click **Create Tunnel**.
3. Cloudflare shows install commands containing a long **token** (the part after `--token` or `tunnel run --token`). Copy only the token.

You should now see the tunnel listed as **Inactive** (or **Down**) until `cloudflared` runs.

*Path from Cloudflare's "Create a tunnel (dashboard)" page, 2026-12-13. Cloudflare renames dashboard menus from time to time; older pages call it Zero Trust > Networks > Tunnels.*

#### A2. Run cloudflared on the NAS

1. In TrueNAS, go to **Apps > Discover Apps**, search for **Cloudflared** and click **Install**.
2. **Tunnel Token:** paste the token from A1.
3. Leave **Host Network** cleared and the other settings at their defaults.
4. Click **Install**.

You should now see `cloudflared` as `Running` under **Apps > Installed**, and the tunnel as **Healthy** in the Cloudflare dashboard.

*Fields from the apps.truenas.com catalog page for Cloudflared (community train); not yet checked on a live system.*

#### A3. Publish the hostname

1. In the Cloudflare dashboard, open the tunnel, go to its **Routes** tab, click **Add route** and choose **Published application**.
2. **Subdomain:** `mcp`. **Domain:** `example.net`. Leave the path empty.
3. **Service URL:** `http://192.0.2.8:8920` (your NAS address and the port from the YAML's `ports` line).
4. Save.

You should now see `mcp.example.net` in the tunnel's routes. Cloudflare creates the DNS record and the certificate by itself. Use a single-level name such as `mcp.example.net`: deeper names need a paid certificate.

#### A4. Limit the API paths (WAF rule)

1. In the Cloudflare dashboard, open your domain and go to **Security rules** (older dashboards: **Security > WAF > Custom rules**). Click **Create rule > Custom rules**.
2. **Rule name:** `truenas-remote-mcp API from Anthropic only`.
3. Click **Edit expression** and paste:

   ```
   (http.host eq "mcp.example.net" and (
     http.request.uri.path in {"/mcp" "/token" "/revoke" "/.well-known/oauth-authorization-server"}
     or starts_with(http.request.uri.path, "/.well-known/oauth-protected-resource")
   ) and not ip.src in {160.79.104.0/21 153.61.208.0/20})
   or (http.host eq "mcp.example.net" and http.request.uri.path eq "/healthz")
   ```

4. **Action:** **Block**. Click **Deploy**.

The free plan allows five custom rules; this uses one.

> **Important:** turn **Bot Fight Mode** off for the zone (**Security > Bots**). It may challenge Claude's servers, which are not browsers, and a WAF rule cannot make an exception to it (§7, D16).

*The menu path is from Cloudflare's WAF documentation; the expression uses documented fields but has not been tested by the author.*

#### A5. Tell the app about the tunnel

Cloudflare puts the visitor's address in the `CF-Connecting-IP` header (one address, set by Cloudflare). The connection the app sees comes from the `cloudflared` container.

1. Leave both values empty for now (the app refuses to start with the header set and no addresses).
2. Finish Parts 6 and 7 first (they work without this), then open `https://mcp.example.net/sessions`. The **Last IP** column of the Claude row shows the address of the `cloudflared` container: that is the address the app sees the proxy connect from.
3. Set both values and click **Update**:

   ```yaml
   TRUENAS_MCP_TRUSTED_PROXY_HEADER: "CF-Connecting-IP"
   TRUENAS_MCP_TRUSTED_PROXY_CIDRS: "<that address>/32"
   ```

After the next connection from Claude, **Last IP** should show an address from Anthropic's ranges. If the `cloudflared` app's address changes after a restart (Docker can hand out a new one), use the whole Docker network instead, for example the `/16` that contains it; only containers on the NAS can use those addresses.

### Path B: your own reverse proxy

A **reverse proxy** is a web server that holds the certificate for `mcp.example.net` and forwards requests to the app. Any proxy works; the examples use **Caddy** because it gets certificates by itself.

#### B1. The public hostname

1. At your DNS provider, create an `A` record for `mcp.example.net` pointing to the proxy's public address, for example `198.51.100.10`.
2. Make sure the proxy can reach the NAS on port 8920: on the same network, or over a VPN such as WireGuard. The `ports` line in the YAML must use the NAS address the proxy reaches.

> **Important:** do not forward port 8920 on your router straight to the NAS. The app has no certificate of its own; it expects the proxy in front.

#### B2. The proxy configuration

A Caddyfile for a proxy that faces the internet directly:

```
mcp.example.net {
	@api {
		path /mcp /token /revoke /.well-known/oauth-authorization-server /.well-known/oauth-protected-resource*
		not remote_ip 160.79.104.0/21 153.61.208.0/20
	}
	respond @api 403
	respond /healthz 404
	request_body {
		max_size 1MB
	}
	reverse_proxy 192.0.2.8:8920
}
```

Caddy gets the certificate, refuses the API paths from anywhere but Anthropic's ranges, and sets `X-Forwarded-For` to the visitor's address (it ignores any `X-Forwarded-For` the visitor sends, unless you configure `trusted_proxies`). With nginx or Traefik, write the same three things: an allow list on the API paths, a block on `/healthz`, and `X-Forwarded-For` set to the connecting address (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`, replacing, not appending).

**If Cloudflare sits in front of your proxy** (the author's setup): proxy the DNS record through Cloudflare, put the path rule in Cloudflare (A4), let the proxy accept connections only from [Cloudflare's addresses](https://www.cloudflare.com/ips/), and set the header from Cloudflare's: in Caddy, `reverse_proxy 192.0.2.8:8920 { header_up X-Forwarded-For {http.request.header.CF-Connecting-IP} }`. Cloudflare's **Authenticated Origin Pulls** (a client certificate Cloudflare shows your proxy) stops anyone from bypassing Cloudflare.

#### B3. Tell the app about the proxy

1. Find the address the app sees the proxy connect from: the proxy's address on the network or VPN that reaches the NAS (on a WireGuard tunnel, the proxy's tunnel address, for example `192.0.2.1`). If unsure, connect Claude first and read **Last IP** on `/sessions` (Path A, step A5.2).
2. Edit the app and set:

   ```yaml
   TRUENAS_MCP_TRUSTED_PROXY_HEADER: "X-Forwarded-For"
   TRUENAS_MCP_TRUSTED_PROXY_CIDRS: "192.0.2.1/32"
   ```

The app uses the **last** address in `X-Forwarded-For` (the one your proxy added), and only when the connection comes from an address in `TRUENAS_MCP_TRUSTED_PROXY_CIDRS`.

### Check the edge (both paths)

From any computer, run (or open the first address in a browser):

```
curl -s https://mcp.example.net/.well-known/oauth-protected-resource
```

From your home connection this should be **blocked** (`403`, or Cloudflare's block page), because you are not Anthropic. That proves the rule works. To see the answer itself, temporarily look from the NAS side, or trust Part 7: if Claude connects, it is answered.

The owner pages are open, so this works from anywhere:

```
curl -si https://mcp.example.net/authorize | head -1
```

You should now see `HTTP/2 400` (or `HTTP/1.1 400`): the server answered and refused a request without parameters. A `502` or `521` means the edge cannot reach the app.

To check the API answers themselves, run these from a machine whose address you add to the rule temporarily (or before you add the rule):

```
curl -s https://mcp.example.net/.well-known/oauth-protected-resource
curl -si -X POST https://mcp.example.net/mcp | grep -i -E '^HTTP|^www-authenticate'
```

You should see a JSON document containing `"resource":"https://mcp.example.net/mcp"`, then `HTTP/2 401` and `www-authenticate: Bearer resource_metadata="https://mcp.example.net/.well-known/oauth-protected-resource/mcp", scope="truenas:read"`. Remove the temporary address afterwards.

## Part 6. Enrol your passkey

The server has no passwords. You sign in to its pages (to approve Claude and to manage connections) with a **passkey**: a login your device creates and keeps for this one website, unlocked with Face ID, Touch ID, Windows Hello, your phone's screen lock, or a touch on a security key.

### How it works (read this first)

There are two different things in this part. Do not mix them up:

| | The **one-time setup code** | Your **passkey** |
|---|---|---|
| What it is | 16 characters such as `ABCD-EFGH-IJKL-MNOP`, printed in the app's log | A login your device creates and stores for you |
| Where it goes | You type it **into the server's web page**, once | Your browser creates it and saves it **by itself** in Apple Passwords / iCloud Keychain, Google Password Manager, 1Password, Windows Hello or your security key |
| What it does | Proves to the server that you are the owner (only someone who can read the NAS log has it) | Signs you in from then on |
| How long it lasts | 15 minutes, one use; useless once a passkey exists | Until you remove it |

> **Important:** the setup code is **not** a password-manager "setup key" or a two-factor (authenticator, TOTP) code. Do not enter it in Apple Passwords, Google Authenticator or any other app. Assistants such as Siri may suggest that; it is the wrong path here. You only ever type it into the page in step 3 below.

### Enrol

1. **Get a fresh code.** Restart the app (**Apps > Installed**, the restart icon on the row), then open its log ([Reading the app's log](#reading-the-apps-log)) and find the plain line:

   `passkey: no passkey enrolled. One-time setup code (valid 15m0s): ABCD-EFGH-IJKL-MNOP`

   The 15 minutes start at that restart, so carry on straight away. Every restart prints a new code while no passkey exists.

   Under it the log prints a link, `passkey: or open https://mcp.example.net/sessions#code=ABCD-EFGH-IJKL-MNOP`, and a QR code of the same link drawn in block characters.
2. **On the device that should hold the passkey** (your phone or computer), open `https://mcp.example.net/sessions` in its normal browser (Safari, Chrome, Edge, Firefox).

   **Shortcut for a phone:** scan the QR code in the log with the phone's camera instead. It opens the same page with the code already filled in ("Code filled in from the QR"); check that it matches the log and go on to the **Create passkey** click in step 3. If the QR looks broken in the log viewer (gaps between the rows, for example), open the plain link instead: it does the same thing. The code travels after the `#` in the link, which browsers never send to a server, and the page removes it from the address bar at once.

   You should now see **Set up your passkey** and "No passkey is enrolled yet. Enter the one-time setup code from this server's log."
3. **Type the code into that page** and click **Create passkey**.
4. **Your device now offers to save a passkey** for `mcp.example.net`. On a Mac or iPhone it says something like "Save a passkey for mcp.example.net?"; on Windows, Windows Hello asks; with a security key, it asks you to touch the key. Confirm with Face ID, Touch ID, your PIN or a touch.

You should now see the **Connected apps** page with "No connected apps." and, under **Passkeys**, one row. The log shows `passkey: credential enrolled`. In Apple Passwords (or your password manager) you will find a new passkey for `mcp.example.net`; you never need to open it.

Enrolment is now closed: the setup code stops working, and no new code is printed at start. Further passkeys can only be added by someone already signed in (below).

*Checked on a live system by a tester (Mac, Safari, Apple Passwords).*

![The Set up your passkey page, as a phone shows it](assets/setup-page.png)

### Add a second passkey (recommended)

If your only passkey is lost, the only way back in is `passkey reset` (Part 9), which also means enrolling again. Add a second one now:

1. On `/sessions`, click **Add another passkey**.
2. Confirm with your **first** passkey (the server asks for a fresh sign-in before it lets anyone add one).
3. Create the new passkey on the other device or security key.

> **Important:** passkeys **sync** within one ecosystem. A passkey saved in iCloud Keychain on your Mac is the same passkey on your iPhone and iPad: that is not a second passkey, and the **Synced** column on `/sessions` shows it. For a real backup, use a different ecosystem (for example Google Password Manager, 1Password or Windows Hello) or a hardware security key you keep somewhere safe.

### Signing in later

Whenever the server needs you (approving Claude in Part 7, opening `/sessions`), the page shows **Sign in with a passkey**. Click it and confirm with Face ID, Touch ID or your PIN; your device picks the right passkey by itself. Nothing to type.

## Part 7. Connect Claude

1. In claude.ai, go to **Customize > Connectors**, click **+ Add**, then **Add custom connector**. (Older versions of the help article say **Settings > Connectors**.)
2. **Remote MCP server URL:** `https://mcp.example.net/mcp` (with `/mcp`).
3. Click **Continue**. Check the name Claude suggests (for example `TrueNAS`) and that the sign-in method is **OAuth**. Do not enter a client ID or secret. Click **Add**, then **Connect**.
4. Your browser opens `https://mcp.example.net/authorize…` and asks for your passkey. Sign in.
5. You should now see **Authorize access**, with the warning **"Only approve if you just clicked Connect in your own claude.ai. Anyone can send you this link."**, the line "The application at **claude.ai** asks to:" and one line per scope: "Read TrueNAS alerts and app updates (`truenas:read`)", and possibly "Stay connected (refresh tokens) (`offline_access`)". With app updates on there is also a checkbox, **unticked**, "Update installed apps (this can restart apps) (`truenas:apps:update`)". **Tick it to allow Claude to update apps**; leave it unticked and Claude can only read.
6. Click **Approve** (after ticking the app-updates box, if you want updates). You are sent back to claude.ai, and the connector shows as connected.

> **Important: why the warning.** claude.ai uses the same identity for every Claude user. A stranger who adds *your* server's address to *their* claude.ai could send you a genuine-looking approval link; approving it would give *their* account access to your alerts (and, with app updates on, the power to update your apps). The server cannot tell the two apart (D21). Approve only right after you clicked **Connect** yourself. If you ever approved one you did not start, revoke it on `/sessions` (Part 9).

> **Important: turning app updates on later.** A connection approved before you enabled app updates keeps only `truenas:read`, and `update_app` answers `insufficient_scope`. Disconnect the connector in claude.ai and connect it again once, and tick the app-updates box on the consent page. If you approved without ticking it, do the same.

*The claude.ai click path is from Anthropic's help article, 2026-12-13.*

### First test

In a new chat, click **+** at the lower left, choose **Connectors**, and turn on the TrueNAS connector. Then ask:

- "Use the TrueNAS connector: are there any alerts on my NAS?"
- "Which of my TrueNAS apps have updates available?"

You should now see Claude call `list_alerts` or `list_app_updates` (Claude asks for permission the first time) and answer with your alerts or apps. If it says the NAS is not reachable (`reachable: false`), see Part 4 and [Troubleshooting](#12-troubleshooting).

## Part 8. Using it

### The tools

| Tool | What it returns |
|---|---|
| `list_alerts` | Every current alert that has not been dismissed in TrueNAS, highest level first, with its text, level, rank and when it first appeared. TrueNAS's combined "applications have updates" alert is included. |
| `list_app_updates` | Every installed app with a pending update: its installed and latest version, and the kind: `version` (a new catalog version) or `image` (same version, newer container image). An app with both appears twice. |
| `update_app` | Only with app updates on. Updates one or more apps that have an update (`names`, 1 to 25; `name` with one app also works). Without `confirm` it returns one preview for the whole set (installed and target version, and kind; add `changelog: true` for the changelogs, which takes longer); with `confirm: true` it starts the updates and answers when all are finished, or after about 20 s with the progress so far: `{confirmed, batch_id, finished, count, totals, results[]}`, one result per app in the order asked, each `{name, from, to, kind, state}` with `state` `SUCCESS`, `FAILED` (with `error`), `TIMEOUT` (no result in 25 min; the job may still be running on the NAS, `list_jobs` shows it), `RUNNING` (updating now) or `QUEUED` (waiting for its turn; it starts by itself). `RUNNING` and `QUEUED` are not failures: the batch goes on by itself, and `get_update_batch` follows it. A name that cannot be updated gets its own `error` (`unknown_app`, `no_update`, `busy`) and the others still run. Apps update one at a time, in the order asked, unless you raise `TRUENAS_MCP_UPDATE_CONCURRENCY`; then apps that depend on each other, such as a downloader and its VPN, may briefly fail health checks, so ask Claude to update those one after the other. An app already being updated or controlled is `busy`; other apps are not affected. A `version` update uses TrueNAS's app upgrade; an `image` update pulls the new images and redeploys. The app restarts. |
| `get_update_batch` | Only with app updates on. The progress of a confirmed `update_app`: every app of the batch with its state, `totals` (done, running, queued, failed, timed out, refused), the app updating now with TrueNAS's own percent and text, and `finished`. `wait_s` (up to 50) waits for the end and returns early when it comes; without `batch_id` it shows your newest batch. Batches are kept in memory (the last 10) and only for the client that started them (all connections of the same client, such as claude.ai, count as one). After a restart of this app the batch is forgotten (`unknown_batch`) and apps that were still `QUEUED` do not start: ask for the remaining updates again. So update this app itself on its own, last. |
| `get_overview` | The place to start for a general question ("what is going on?"): alerts, app updates, app states, system and certificates, pools, snapshot tasks and the last day's changes in one call. A part that cannot be read (for example a missing role) is named in `errors` and the rest is still answered. |
| `get_app_logs` | Only with app logs on (`TRUENAS_MCP_ENABLE_APP_LOGS=true`). Reads the newest lines (`lines`: default 100, up to 100,000, per app) of one or more apps (`names`, 1 to 10, read at the same time; `name` for one) that are running, deploying or crashed, for "why is this app failing?". Each app is checked on its own, and a failing app gets its own `error` while the others are still read. Pass `container` (a service name) with exactly one app that has several; the error `choose_container` lists them. It waits up to 10 s (half a second of silence ends it early) and never streams. Escapes and control characters are removed, lines are cut at 2,000 characters, values after `password`, `token`, `api_key`, `authorization` and similar, and bearer tokens, show as `[redacted]`, and the answer is capped at 64 KiB, split evenly between the apps (`truncated: true` and `next_skip` when older lines were dropped). To find lines in a long log use `contains`, `since` (RFC 3339) and `level` (`error` or `warning`); to read further back pass `skip` (the `next_skip` of the last answer). Each app reports `scanned` and `matched` counts. The server's own app is refused (`own_app`). Needs the app-logs box on the consent page (`insufficient_scope` otherwise): disconnect and reconnect the connector once after enabling it, and tick the box. |
| `control_app` | Only with app control on (`TRUENAS_MCP_ENABLE_APP_CONTROL=true`). Starts, stops or redeploys one or more apps (`names`, 1 to 25; `name` with one app also works; `action`: `start`, `stop` or `redeploy`, the same for all). Without `confirm` it returns one preview for the set (each app's current state); with `confirm: true` it runs the jobs in parallel (`TRUENAS_MCP_CONTROL_CONCURRENCY` at once, the rest `QUEUED`) and waits up to 10 minutes for each (it answers `state: RUNNING` after about 80 s for any job still going). It returns `{confirmed, count, results[]}`, one result per app in the order asked; an app that is refused gets its own `error` and the others still run. Apps that depend on each other (a downloader and its VPN) may briefly fail health checks when acted on together. `start` needs the app `STOPPED` or `CRASHED`; `stop` needs `RUNNING`, `DEPLOYING` or `CRASHED`; `redeploy` works in any state but `STOPPING`; otherwise the error is `wrong_state`, naming the current state. The server's own app is refused (`own_app`), and an app that already has an update or control job is `busy`, whichever tool started it. Needs the app-control box on the consent page (`insufficient_scope` otherwise): disconnect and reconnect the connector once after enabling it, and tick the box. Claude is told to act only on an app you named in the conversation. |
| `control_vm` | Only with VM control on (`TRUENAS_MCP_ENABLE_VM_CONTROL=true`). `start`, `stop` (asks the guest to shut down; reported FAILED if it is still running afterwards), `restart`, `poweroff` (pulls the plug), `suspend` or `resume` for one or more VMs (`names`, 1 to 25). Preview without `confirm`; each VM has its own result (`unknown_vm`, `wrong_state`, `busy`, `not_enough_memory`). A VM never starts with memory overcommit. |
| `get_vm_options`, `edit_vm`, `edit_vm_device`, `create_vm`, `delete_vm`, `convert_vm_disk` | Only with VM management on (`TRUENAS_MCP_ENABLE_VM_MANAGE=true`). The options are the valid NIC interfaces, display addresses, free zvols, PCI and USB devices, CPU models and resolutions. `edit_vm` changes settings (a rename needs the VM stopped; secure boot only at creation); `edit_vm_device` adds, updates or removes a disk, image file, CD, NIC, display, PCI or USB device (removal needs the VM stopped and keeps the disk unless `delete_storage` and the VM's name typed again; a zvol with snapshots is refused by TrueNAS and nothing is lost); `create_vm` creates a VM with devices, or clones one with `clone_from` (a failed device leaves the VM in place and names the failure); `delete_vm` needs the VM stopped and keeps its disks unless `delete_disks` and the name typed again; `convert_vm_disk` converts a zvol to an image file or back (one conversion at a time; the VMs involved stay locked until it ends). Every write previews first (`confirm: true` to act), refuses a disk another VM uses, or a zvol a share or replication uses (`in_use`), and a PCI device the host needs or cannot release (`host_device`) and paths outside `/dev/zvol/` and `/mnt/`, and is `busy` while another change to that VM runs. A display password is input only: it is never shown or logged. |
| `list_vms` | Every virtual machine with its state (`RUNNING`, `STOPPED`, `SUSPENDED`, `ERROR`), `autostart`, CPU, memory and devices (disks, NICs, display, passthrough). Needs `VM_DEVICE_READ`. Display passwords, disk serials and the text of extra QEMU arguments (`custom_qemu_args` says whether any are set) are never shown. `autostart` applies only when the NAS boots, so a VM that crashed stays off until someone starts it. |
| `get_system_logs` | Only with system logs on (`TRUENAS_MCP_ENABLE_SYSTEM_LOGS=true`). The newest lines of `source` `kernel` (`kern.log`, then its rotation `kern.log.1`), `system` (`syslog`, then `syslog.1`) or `vm` (the QEMU log of the VM named in `vm`, exact name, else `unknown_vm`), for "why did it stop?". Times are returned as RFC 3339 UTC; the NAS timezone comes from `TZ` or from TrueNAS (`SYSTEM_GENERAL_READ`), and a line with no year gets the year that puts it in the past. Filters, paging, caps and redaction are those of `get_app_logs` (`lines`, `contains`, `since`, `level`, `skip`, 64 KiB), plus `until`. A VM's QEMU command line is left out unless `contains` asks for it. The read goes backwards from the end of the file and stops at `since`, at `lines` lines or after 64 MiB (`incomplete` with `stop: size`). The VM log is fetched through TrueNAS (a one-time download link on the NAS, over the pinned certificate; the link is never logged), keeping the last 8 MiB. Kernel and system without the mount answer `not_configured`. Needs the system-logs box on the consent page (`insufficient_scope` otherwise): disconnect and reconnect once after enabling it. |
| `list_jobs` | The newest TrueNAS jobs (`limit` up to 100, `method_prefix`, `state`): method, target (the first argument when it is a name or number, nothing else), state, percent, progress text, times, error. TrueNAS shows the key only its own jobs, so a job missing here may have been started by someone else. |
| `get_system_load` | Mean and peak CPU, memory, load, and throughput per network interface and per disk over the last `minutes` (1 to 1,440, default 10), busiest first, at most 20 of each. Disks are named by device (`sda`), never by serial. Needs `REPORTING_READ`. |
| `get_changes` | What changed since the last call: new, cleared or re-levelled alerts, new or resolved updates, VM state changes (with `VM_DEVICE_READ`), and the NAS becoming unreachable or reachable again. Called without a cursor it returns the current state as a starting point plus a cursor. |

Alert levels are explained to Claude with a rank (§5):

| Rank | Level | Meaning |
|---|---|---|
| 1 | INFO | Informational; no action needed |
| 2 | NOTICE | Worth knowing; no immediate action |
| 3 | WARNING | Something needs attention soon |
| 4 | ERROR | Something failed; action needed |
| 5 | CRITICAL | A failure in progress that needs prompt attention (e.g. a degraded pool) |
| 6 | ALERT | Serious; act immediately |
| 7 | EMERGENCY | The system is unusable or data is at risk now |

### Example questions

- "Is anything on the NAS at WARNING or above?"
- "Summarise my TrueNAS alerts in one line each and tell me which need action today."
- "Which apps have a new version, and which only a newer image?"
- For a scheduled task: "Call get_changes with the cursor from your last run (or none the first time). Tell me only about new alerts at WARNING or above and new app versions. Keep the new cursor for next time."

With app updates on:

- "Update nextcloud."
- "Update all my out-of-date apps — preview first."

Claude is told to preview first and to update only an app you asked for in the conversation, or when a scheduled task's instructions explicitly allow it. Every update is logged at `WARN` in the app's log, with the app, versions, result and client. The name must be exactly an installed app that has an update right now; anything else is refused.

### Let Claude tell you when something changes (scheduled routine)

This is what the server is built for: a scheduled Claude task that checks every so often and messages you only when something is new.

1. In the connector's settings (**Settings > Connectors**, or **Connections** in the Claude desktop app), set the three reading tools (`get_changes`, `list_alerts`, `list_app_updates`) to **Always allow**. A scheduled task cannot stop and wait for your click, and these only read. If app updates are on, leave `update_app` on **Needs approval**, so Claude asks you before each update; set it to Always allow only if you want a routine to update apps by itself, and say so in the routine's instructions.
2. Ask Claude to set up a routine, for example: "Check the TrueNAS connector every hour and tell me when an alert appears, changes level or clears, and when an app gets an update." Claude may offer the schedule itself after the first test.
3. **Every hour** is a good default: `get_changes` returns only what changed, so a quiet hour costs almost nothing and you hear nothing. An alert you already know about (a degraded pool you are handling, say) is reported once, and again only when it changes or clears. App updates appear within the hour of TrueNAS noticing them; TrueNAS itself checks once a day.

*Checked with the Claude desktop app by a tester.*

Alert text comes from other software, so the server strips HTML and caps its length, and hands it to Claude as data, not instructions (D17).

## Part 9. Sessions and revoking

Open `https://mcp.example.net/sessions` (sign in with your passkey). The **Connected apps** page shows:

- **Connected apps:** every client you approved, with **Client** (its site, such as `claude.ai`), **Scope**, **Created**, **Last used** and **Last IP**. **Revoke** ends one; **Revoke all** ends every one. A revoked client must be connected again (Part 7).
- **Passkeys:** each passkey's short **ID**, **Created**, **Last used** and **Synced** (yes when it is a synced passkey, such as iCloud Keychain or Google Password Manager). **Remove** deletes one; removing the last one is refused.
- **This browser:** **Sign out** ends this browser's session; **Sign out everywhere** ends every browser's session (connected apps keep working).
- **Add another passkey.**

Claude's access token lasts 15 minutes and is renewed automatically, with no end date while it is used (D11). Revoking deletes both tokens, so it takes effect at Claude's next request.

### When you cannot sign in: `revoke --all` and `passkey reset`

Two emergency commands work on the stored data directly. They need the app **stopped** (the running server keeps its database locked). Without a shell, you run them by editing the app so that it starts with the command instead of the server, then edit it back. *This method follows from how the image is built; not yet checked on a live system.*

- `revoke --all`: ends every connected app and every browser session.
- `passkey reset`: deletes every passkey and browser session. The next normal start prints a new setup code (Part 6). Connected apps are not touched; revoke them on `/sessions` after you enrol again if needed.

1. Edit the app ([Changing a value later](#changing-a-value-later)). Under `mcp:`, change `restart: unless-stopped` to `restart: "no"` and add a `command` line:

   ```yaml
       restart: "no"
       command: ["passkey", "reset"]     # or ["revoke", "--all"]
   ```

2. Click **Update**. TrueNAS stops the server and starts the container once with the command; it exits by itself. The app shows as stopped or exited.
3. Read the log. You should see `removed every passkey and signed out every owner session; the next start prints a new setup code` (or `revoked 3 grant(s) and signed out every owner session`).
4. Edit the app again: delete the `command` line, put back `restart: unless-stopped`, click **Update**, and start the app if it stays stopped.

If step 3 shows `error: open /data/oauth.db (is the server still running? stop it first): timeout`, the server was still running: stop the app (**Apps > Installed**, the stop icon on the row) and repeat step 2.

## 10. Updating

An update keeps everything (your passkey, connected Claude clients, the change history) as long as the dataset mounted at `/data` and the public hostname stay the same. A release that changes the stored data format says so in its notes and migrates the data on its first start; rolling back past such a release is refused with a clear message (`data in /data was written by format N (app vX); this build reads up to M: use that version or newer`) instead of misreading the data.

> **Important:** the passkey is tied to the public hostname. If you change `TRUENAS_MCP_PUBLIC_URL`, stop the app, run `passkey reset` (Part 9), enrol a passkey again with the new setup code, and reconnect Claude to the new address.

### Optional: verify the signature

Every release image is signed by the project's release workflow with **cosign** (a tool that checks who built an image). On a computer with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) installed:

```
cosign verify ghcr.io/corytron/truenas-remote-mcp@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/corytron/truenas-remote-mcp/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

You should see `Verification for ghcr.io/corytron/truenas-remote-mcp@sha256:… --` followed by "The cosign claims were validated" and "The code-signing certificate was verified". An image that fails was not built by the release workflow: do not install it, and report it ([SECURITY.md](../SECURITY.md)).

### Update

1. On the [Releases page](https://github.com/corytron/truenas-remote-mcp/releases), note the new version tag and digest, and read the notes for anything to change.
2. Edit the app and change the `image:` line to the new tag **and** digest.
3. Click **Update**.

You should now see, in the log, `"msg":"listening"` with the new `"version"`. Your passkey, connected apps and change feed are kept: they are in the dataset. TrueNAS's own **Update** badge does not apply to this app: the pinned image is changed only by you.

### Roll back

Edit the app and put back the previous `image:` line (keep a note of it before you update). Release notes say when a version changes stored data in a way an older version cannot read.

> **Important:** never delete the app to "reset" or update it, and never empty the dataset. The dataset holds your passkey, Claude's connection and the change feed's history; an empty one means enrolling and connecting again, and Claude's next `get_changes` sees everything as new.

### Renaming an existing install from mcp-reader

Installs made before this version used a user, group and privilege named `mcp-reader` / `mcp-read-alerts-apps`. The server works with any name (`TRUENAS_MCP_NAS_USER`), but to match this guide:

1. **The user:** **Credentials > Users**, `mcp-reader` > **Edit**, change **Username** to `truenas-mcp`, **Save**.
2. **The group:** **Credentials > Groups**, `mcp-reader` > **Edit**, change **Name** to `truenas-mcp`, **Save**.
3. **The privilege:** privilege names cannot be changed. Under **Credentials > Groups > Privileges**, create a new one named `truenas-mcp` with **Local Groups** `truenas-mcp` and the roles you chose in Part 1 (`ALERT_LIST_READ` with `APPS_READ` or `APPS_WRITE`, and the optional health roles). Then delete the old `mcp-read-alerts-apps`.
4. **A new key:** keys made before a rename are not reliable (this was tested). In **System > Shell**, run the Part 1, Step 3 command (with a new name such as `truenas-remote-mcp-2`) and copy the key.
5. **The app:** edit it, set `TRUENAS_MCP_NAS_USER` to `truenas-mcp` and `TRUENAS_MCP_NAS_API_KEY` to the new key (and `TRUENAS_MCP_ENABLE_APP_UPDATES` if you want app updates), then **Save**. The log should show no `truenas session ended` warnings.
6. **The old key:** find its id with `midclt call api_key.query '[["username", "=", "truenas-mcp"]]' | jq -c '.[] | {id, name}'` and delete it with `midclt call api_key.delete <id>`.

## 11. Uninstalling

1. **Claude:** in claude.ai, **Customize > Connectors**, open the TrueNAS connector and remove it.
2. **The app:** **Apps > Installed**, click `truenas-remote-mcp`, stop it, then **Delete**. In the dialog select **Remove Images**, tick **Confirm**, and click **Continue**.
3. **The dataset:** **Datasets**, select `truenas-remote-mcp`, and delete it (TrueNAS asks you to type its name). This erases the passkeys, connections and change history.
4. **The edge:** Path A: delete the `cloudflared` app (if nothing else uses it), the tunnel in **Networking > Tunnels**, the DNS record for `mcp.example.net`, and the WAF rule. Path B: remove the site from the proxy and the DNS record.
5. **The API key:** **Credentials > Users**, `truenas-mcp` > **View API Keys**, delete the `truenas-remote-mcp` key.
6. **The privilege:** **Credentials > Groups > Privileges**, delete `truenas-mcp`.
7. **The user and group:** **Credentials > Users**, delete `truenas-mcp` (allow TrueNAS to delete its primary group, or delete the `truenas-mcp` group under **Credentials > Groups** afterwards).
8. **Your passkey:** in your device's password or passkey manager, delete the passkey for `mcp.example.net`.

*Delete dialog fields from the apps.truenas.com docs; the key, privilege and user delete buttons are not described step by step in the 25.10 docs.*

## 12. Troubleshooting

Start with the app's log ([Reading the app's log](#reading-the-apps-log)). If the app keeps restarting, the reason is in the last lines before each restart. A start with several configuration mistakes lists them all on consecutive lines after `configuration error:`.

| Where | What you see | What it means and what to do |
|---|---|---|
| **Apps** | The app starts and stops by itself, and **Logs** shows nothing | The container exits at once, so there is no log to show. Check the `image` tag first: it must be `v1.0-beta.2` or newer (older builds expect key files and stop immediately). Then check the YAML for two settings on one line or a setting listed twice (the later one wins). |
| Siri, Apple Passwords or an authenticator app | It asks for a "setup key" or offers to add a verification code | Wrong place. The one-time setup code is typed into the server's **Set up your passkey** page only (Part 6). The passkey itself is created and saved by your browser. |
| Log, at start | `configuration error: TRUENAS_MCP_PUBLIC_URL is required` (or `TRUENAS_MCP_NAS_URL is required`) | The line is missing or empty in the YAML. Edit the app and fill it in (Part 3). |
| Log, at start | `configuration error: TRUENAS_MCP_PUBLIC_URL must be an https origin without a path` | It must be exactly `https://mcp.example.net`: `https`, no `/mcp`, no trailing path. |
| Log, at start | `configuration error: TRUENAS_MCP_NAS_URL must start with wss://` | Use `wss://192.0.2.8/api/current`, not `https://` or `ws://`. |
| Log, at start | `configuration error: TRUENAS_MCP_NAS_FINGERPRINT: truenas: fingerprint must be a SHA-256 in hex (32 bytes)` | The fingerprint is incomplete or has extra characters. Copy the whole value after `NAS certificate SHA-256 is` (64 hex characters, colons allowed), or leave it empty to see it again (Part 4). |
| System > Shell, Part 1 Step 3 | `[EINVAL] api_key_create: User lacks privilege role membership.` | The privilege has no group. Edit `truenas-mcp` under **Credentials > Groups > Privileges**, add `truenas-mcp` to **Local Groups**, save, and run the command again. |
| **My API Keys > Add** | `truenas-mcp` is not in the **Username** list | Expected: the form offers only administrator users. Create the key in the web shell (Part 1, Step 3). |
| Log, at start | `configuration error: TRUENAS_MCP_NAS_API_KEY or TRUENAS_MCP_NAS_API_KEY_FILE is required` | The API key line is missing or empty. Paste the key from Part 1, Step 3. |
| Log, at start | `configuration error: TRUENAS_MCP_CURSOR_KEY_FILE unset, internal key: create cursor_key: open /data/…: permission denied` (or `session_key`) | The app cannot write to the dataset. Check the `volumes` path is the dataset from Part 2, created with the **Apps** preset, and that the YAML still has `user: "568:568"`. If the parent dataset was made with the Generic preset, create the dataset again under an Apps-preset parent. |
| Log, WARN | `… /data/cursor_key is group- or world-readable …` (or `session_key`) | The generated key file shows group read permission. Harmless on a dataset made with the **Apps** preset: its inherited ACL gives the `apps` group access, and only the app runs as that group. Nothing to do. On any other dataset, make sure no other user or app can read it. |
| Log, at start | `… internal key: /data/session_key is shorter than 48 bytes; delete it to regenerate` or `… is not a regular file` | The key file in the dataset is damaged. Please open an issue with the line. The way back without a shell is to delete the app's dataset and create it again (Part 2); you lose the passkey and connections, and enrol and connect again. |
| Log, at start | `configuration error: TRUENAS_MCP_TRUSTED_PROXY_HEADER requires TRUENAS_MCP_TRUSTED_PROXY_CIDRS` | You set the header but not the address it is believed from. Set both, or neither (Part 5). |
| Log, at start | `configuration error: TRUENAS_MCP_TRUSTED_PROXY_CIDRS: netip.ParsePrefix("192.0.2.1"): no '/'` | Each address needs a size: `192.0.2.1/32`. Separate several with commas. |
| Log, at start | `configuration error: TRUENAS_MCP_LOG_LEVEL must be debug, info, warn or error` | Fix the value; `info` is the default. |
| Log, at start | `configuration error: TRUENAS_MCP_POLL_INTERVAL must be a duration of at least 1s` | Only if you added this optional line: use a value like `1m`, or remove it. |
| Log, at start | `configuration error: TRUENAS_MCP_NAS_API_KEY_FILE: …` | Only if you use a key file instead of the environment value: the file is missing, unreadable, writable by others, or empty. The plain `TRUENAS_MCP_NAS_API_KEY` line is simpler. |
| Log, WARN | `TRUENAS_MCP_NAS_API_KEY and TRUENAS_MCP_NAS_API_KEY_FILE are both set; using the file` | Remove one of them. |
| Log, WARN | `secret file /run/… is world-readable` | A key file you supplied can be read by other users. Harmless in the container, but tighten it. |
| Log, ERROR | `exiting` with `"err":"oauth store: timeout"` (or `change store: timeout`) | Another copy of the app is using the same dataset. Make sure only one app points at it, then start again. |
| Log, ERROR | `exiting` with `"err":"oauth store: open /data/oauth.db: permission denied"` | As for `permission denied` above. |
| Log, WARN, every 5 min | `NAS certificate SHA-256 is AB:CD:… — verify it, then set TRUENAS_MCP_NAS_FINGERPRINT` | Expected on the first start: do Part 4. |
| Log, WARN | `NAS certificate read failed` with `dial tcp 192.0.2.8:443: connect: connection refused` (or `i/o timeout`) | The app cannot reach the TrueNAS web interface at that address and port. Check `TRUENAS_MCP_NAS_URL`: the address, and the port if the web interface is not on 443 (**System > General Settings > GUI**). |
| Log, WARN | `NAS certificate read failed` with `… no such host` | The name in `TRUENAS_MCP_NAS_URL` does not resolve inside the container. Use the NAS's IP address. |
| Log, WARN | `NAS certificate read failed` with `bad NAS URL` | The URL cannot be parsed. Use `wss://192.0.2.8/api/current`. |
| Log, WARN | `truenas session ended` with `"err":"…truenas: certificate fingerprint does not match the pin"` | The NAS presents a different certificate from the one you pinned: it was replaced or renewed, or the address points elsewhere. Clear the fingerprint, restart, and verify the new one (Part 4). |
| Log, WARN | `truenas session ended` with `"err":"truenas: login rejected: …"` | TrueNAS refused the key: wrong key, wrong user name, the key expired or was deleted, or the user lost its privilege. Check Part 1 and paste a fresh key. |
| Log, WARN | `truenas session ended` with `dial: …` or `read: …` | The connection to TrueNAS dropped (NAS restart, network). The app reconnects by itself, waiting longer each time (up to 5 minutes). Nothing to do unless it continues. |
| Log, WARN | `ignoring unanswerable frame` | TrueNAS sent something the app does not understand. Harmless; report it if it repeats. |
| Log, WARN | `passkey: no passkey enrolled; a one-time setup code was written to stderr` | Expected until Part 6. The code is on the plain line just before or after it. |
| Log, WARN | `passkey: setup code burned after too many wrong guesses` | Too many wrong codes were tried (perhaps by someone else). Restart the app for a new code. If you did not cause it, someone is probing your sign-in page. |
| Sign-in page | An error after **Create passkey** | The code was mistyped, already used, or older than 15 minutes, or the device declined to create the passkey. Restart the app and use the new code. |
| Log, WARN | `passkey: credential enrolled` / `passkey: credential removed` / `oauth: owner removed a passkey` | A passkey was added or removed. Expected after your own changes; if not, check `/sessions` at once. |
| Log, ERROR | `passkey: sign count regression; credential may be cloned, sign-in refused` | A passkey reported a counter lower than before, which can mean it was copied. Sign in with another passkey and remove that one on `/sessions`; if you have no other, use `passkey reset` (Part 9). |
| Log, INFO | `oauth: client rejected` with `"client_id":"https://…"` | A client tried to connect with an identity that is not on the allowlist, or with a callback that does not match. claude.ai and Claude Code are built in. For another MCP client, add its client_id address to `TRUENAS_MCP_CLIENT_IDS` (Part 3, optional lines). If it was not you, nothing to do: the attempt was refused. |
| Log, WARN | `oauth: refresh token reuse; family revoked` | A renewal token was used twice. That can be a network retry, or a stolen token. The connection was ended for safety: reconnect Claude (Part 7) and look at `/sessions` for anything you do not recognise. |
| Log, WARN | `oauth: authorization code replayed; family revoked` | An approval was presented twice; the connection it created was ended. Reconnect Claude. |
| Log, ERROR | `oauth: …` with a database error (`oauth: store code`, `oauth: put grant`, `oauth: rotate refresh`, `oauth: purge`) | The dataset could not be written: full pool or a storage problem. Check the pool in **Storage**. |
| Log, WARN | `list_app_updates: app.query failed` | TrueNAS refused or failed the apps query. If it repeats, check the privilege still has `APPS_READ` or `APPS_WRITE` (Part 1, Step 2). |
| Claude | `update_app` is not offered | App updates are off. Set `TRUENAS_MCP_ENABLE_APP_UPDATES` to `true` (Part 3) and restart; the log then says `app updates enabled`. |
| Claude, `update_app` | `insufficient_scope` | The connection was approved before app updates were on. Disconnect and reconnect the connector in claude.ai (Part 7). |
| Claude, `update_app` | `state: FAILED`, error mentions not authorized | The privilege has `APPS_READ`, not `APPS_WRITE`. Edit the privilege's roles (Part 1, Step 2), or turn app updates off. |
| Claude, `control_app` | `insufficient_scope` | The connection was approved before app control was on, or the box was not ticked. Disconnect and reconnect the connector (Part 7) and tick "Start, stop and redeploy apps". |
| Claude, `control_app` | `own_app` or `wrong_state` | `own_app`: Claude tried this server's own app, which is always refused. `wrong_state`: the app's state does not suit the action (for example start on a running app); the message names the state. |
| Claude, `control_app` | `state: FAILED`, "refused to start" | The privilege has `APPS_READ`, not `APPS_WRITE`. Edit the privilege's roles (Part 1, Step 2), or turn app control off. |
| Claude, `update_app` | `busy` (on one app) | That app already has an update or control job running (it can take several minutes). Other apps in the same call are not affected. Wait and try again; check the log for `app update finished`. |
| Claude, `update_app` | `state: RUNNING` or `QUEUED` | Not a failure: the updates were still going when Claude's call returned, and they go on by themselves. Ask Claude to follow the batch (`get_update_batch`) until it is finished. |
| Claude, `get_update_batch` | `unknown_batch` | The app was restarted since, the batch is older than the last 10, or another client started it. `list_jobs` shows the TrueNAS jobs and `list_app_updates` what is still out of date. |
| Log, ERROR | `get_changes: journal read failed` | The change feed could not be read from the dataset; as for database errors above. |
| Log, ERROR | `background task exited early` | An internal task stopped; the app exits and TrueNAS restarts it. Report it if it repeats. |
| Log, WARN | `background tasks did not stop in time` | At shutdown, cleanup took over 10 seconds. Harmless once; report if frequent. |
| Log, WARN | `DEV INSECURE OWNER: …` | A development flag is set. It must never appear on your NAS: remove any `command` line with `--dev-insecure-owner`. |
| Log, after `command` | `error: open /data/oauth.db (is the server still running? stop it first): timeout` | `revoke --all` or `passkey reset` ran while the server held the database. Stop the app and repeat (Part 9). |
| claude.ai | "Couldn't connect" or a timeout when adding the connector | Claude's servers cannot reach the API paths: the edge is down, or the allow rule does not match Anthropic's current addresses. Check the [IP addresses page](https://platform.claude.com/docs/en/api/ip-addresses) for changes (D18) and the edge checks in Part 5. |
| Claude's answer | `reachable: false` | The app is not logged in to TrueNAS: the fingerprint is not set yet (Part 4), or one of the `truenas session ended` rows above applies. |
| Claude's answer | `invalid_cursor` | A scheduled task passed a damaged cursor. Call `get_changes` without a cursor to start again. |
| Claude's answer | `nas_error` | TrueNAS failed the apps query; see `list_app_updates: app.query failed`. |
| Browser | `502`, `521` or "Bad gateway" at `mcp.example.net` | The edge cannot reach the app: check the app is `Running`, the `ports` line uses the address the edge reaches, and the edge points at port 8920. |
| Browser | `403` on `/mcp` or `/.well-known/…` | Expected from anywhere but Anthropic's addresses: the edge rule works. |

## 13. Things that look wrong but are not

- **The log warns about the NAS certificate on every start before Part 4.** That is the fingerprint bootstrap: the app shows the fingerprint and waits for you. It never trusts it by itself.
- **`/healthz` returns `{"status":"ok"}` while Claude says `reachable: false`.** Health means "the app is running", not "TrueNAS is reachable", so a NAS problem never makes TrueNAS restart the app over and over.
- **`list_alerts` returns an empty list with `reachable: false` instead of the last known alerts.** On purpose: old data must not look current. `get_changes` records the outage as `nas_unreachable`.
- **The first `get_changes` reports every existing alert and update as new.** A new install starts from nothing, so everything present is "new" once. After that only real changes appear.
- **The combined "apps have updates" alert is in `list_alerts` but not in `get_changes`.** `get_changes` reports each app's update instead (D5).
- **Opening `https://mcp.example.net/mcp` in a browser is refused.** Only Claude's servers may call it (Part 5), and even they need a token.
- **The app's environment shows the API key in the TrueNAS edit screen.** TrueNAS keeps app settings in its configuration, visible to administrators only. The key can read alerts and apps, and with `APPS_WRITE` also change apps (Part 1).
- **A new setup code appears after every restart until you enrol.** Each start issues a fresh code; the old one stops working.
- **The log warns that `cursor_key` or `session_key` is group-readable.** On an Apps-preset dataset the inherited ACL gives the `apps` group access; only this app runs as that group.
- **TrueNAS shows no update badge for this app.** Its image is pinned by digest; you change it yourself (section 10).

## 14. Limits

- **Reads, plus app updates and app control if you turn them on.** No dismissing alerts, no installing or deleting apps, no shell (§1). The only changes it can make are updating an app with `update_app` (D27), and starting, stopping or redeploying one with `control_app` (D32), never this server's own app.
- **One owner, one NAS.** No multiple users or systems.
- **Two kinds of data:** alerts and app updates. Pools, disks, shares and snapshots are visible only as far as TrueNAS raises alerts about them.
- **TrueNAS SCALE 25.10 or later.** Older versions and TrueNAS CORE are not supported.
- **The API key expires** after the period you chose (two years recommended). Planned: a change-feed warning 30 days before; not in this beta. Note the date and replace the key in time.
- **The edge allow list is only as current as you keep it** (D18). If Anthropic adds addresses, Claude fails until you update the rule.
- **Anyone on your network can reach port 8920 on the NAS.** TrueNAS has no per-app firewall in the UI. The API still needs a token and the owner pages a passkey, but if you want to keep the port off your LAN, bind it to a VPN address (Path B).
- **Changes reach Claude within about a minute** for alerts; app updates are checked by TrueNAS once a day, and reread by the app when that check finds something, plus every 6 hours.
- **A very short alert can be missed.** The app compares TrueNAS's state once a minute, so an alert that appears and clears within less than that may not be reported: 10 seconds long is caught about one time in six, 30 seconds one in two, a minute or more always. Claude's routine can run as rarely as every few weeks (the history is kept 30 days) without losing a change.
- **Not tried:** Path A as a whole, the TrueNAS UI paths marked in this guide, Traefik and nginx.

## Glossary

- **Alert:** a TrueNAS notice under the bell icon, with a level from INFO to EMERGENCY.
- **API key:** a long secret string a program uses instead of a password to log in to TrueNAS.
- **Apps preset:** a dataset setting that lets TrueNAS's `apps` user (number 568) write to the dataset.
- **CIDR:** an address range written as address/size, such as `192.0.2.1/32` (one address) or `160.79.104.0/21` (2,048 addresses).
- **Cloudflare Tunnel / cloudflared:** Cloudflare's service that reaches your server through an outbound connection from the `cloudflared` program, so no port is opened at home.
- **Connector (custom connector):** claude.ai's name for a remote MCP server you add yourself.
- **cosign:** a tool that checks a container image's signature.
- **Dataset:** a ZFS filesystem on a TrueNAS pool, created under **Datasets**.
- **Digest:** the `sha256:…` fingerprint of one exact container image.
- **Edge:** whatever gives the server its public HTTPS address: Cloudflare, a reverse proxy, or both.
- **Fingerprint (SHA-256):** a 64-character code that identifies one certificate.
- **MCP (Model Context Protocol):** the standard by which an assistant calls tools on another system.
- **OAuth:** the standard by which you let an app (Claude) use a service on your behalf without giving it your login; you approve once, and it gets tokens.
- **Passkey:** a login stored on your device and unlocked by fingerprint, face, PIN or a security key touch; tied to one site name, so it cannot be phished to another. Your browser creates and saves it for you; it is not the same as the one-time setup code, which you type into the server's page once to create the first passkey.
- **Privilege:** a TrueNAS permission set given to a group, made of roles.
- **Reverse proxy:** a web server that holds the certificate and forwards requests to an app behind it.
- **Role:** a named TrueNAS permission, such as `ALERT_LIST_READ` (read alerts) or `APPS_READ` (read apps).
- **Self-signed certificate:** a certificate made by the NAS itself rather than a public authority; browsers warn about it.
- **Setup code:** the one-time, 15-minute code in the log that allows the first passkey.
- **Token:** a random string Claude presents on each request; access tokens last 15 minutes and are renewed with a refresh token.
- **WAF (web application firewall):** rules at the edge that block requests, here by path and address.
- **YAML:** the plain-text format TrueNAS uses for custom apps (Docker Compose).
