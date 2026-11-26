# Security policy

Hearthgate exists to keep a low-trust server from reaching into a home network, so a flaw in that boundary is the most serious kind of bug this project can have.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for a suspected vulnerability.

Include what you can of:

- the Hearthgate version or commit, and your `hearthgate.yml` with addresses and hostnames changed
- what an attacker can do, and from where (the internet, the edge server, a published app, a container on one of the Hearthgate networks)
- steps or a script that demonstrates it

You should get a first reply within a week. Please allow time for a fix to be released before publishing details.

## What counts

In scope, assuming the attacker fully controls the edge server:

- reaching anything at home other than the gateway's TLS listener on port 443
- reading or altering the contents of published traffic
- obtaining TLS private keys, the home WireGuard key, or `hearthgate.yml`
- changing which services are published or which agent ports home will connect to
- getting `ctl` to run attacker-chosen commands at home, for example through output returned from the edge

Also in scope:

- a published app on `hearthgate-dmz` reaching edge agents or the tunnel
- anything in `hearthgate.yml` or `ctl`'s inputs that lets a value escape into generated configs or shell commands

The web UI (port 8484 at home) is in scope too:

- signing in, or claiming the UI with the setup code, without the password or the code; getting past the backoff, or a session that outlives its timeouts, a password change or `web reset-password`
- CSRF: making a signed-in browser change something from another site
- output from the edge (logs, status, `ssh` errors, check results), or hostile content in the gateway's status file or Caddy's access log, reaching the UI's pages as anything but escaped text, or causing anything but wrong numbers
- the live updates (server-sent events) delivering one session's data to another, or to no session, and any key or other secret in them
- the edge's private or preshared key, or any key from `generated/state.json`, in a response to anyone who is not signed in, or shown without the user asking
- the UI writing anything outside `generated/` and its own `web-data` volume, in particular `docker-compose.yml` or `.env`, or following a link out of them
- the files the UI writes under `generated/home/tunnel/` making the gateway run anything, or load a setting outside the watcher's whitelist
- the access log keeping anything it is meant to delete (see below)

Out of scope, because the design accepts them (see the README's security model):

- the edge dropping, delaying or observing the metadata of traffic
- the edge forging the client address that home logs
- the edge returning false data from agents
- an attacker who already has the UI's password, a root shell on the home server, or the contents of `generated/` or `web-data`
- vulnerabilities in the apps you publish, or in the upstream software Hearthgate runs (linuxserver/wireguard, Caddy, nginx, Alpine), unless Hearthgate's configuration makes them reachable where they otherwise would not be

## What the web UI can and can't do

The UI is the one long-running program that listens on the home network, so this is what its design allows.

- **It can write** `generated/` (the config `hearthgate.yml`, `state.json`, `known_hosts`, `edge.pushed`, and the rendered `home/` and `edge/` files) and its own `web-data` volume. **It can't write** `docker-compose.yml` or `.env`: the project is mounted read-only, the directories other containers mount from `generated/` are pinned by their own mounts so they can't be replaced by links, and only `ctl` writes `.env`. So a compromised UI can't pick the images, capabilities or mounts of the gateway, or of `ctl`. The container also runs with a read-only root, no capabilities after start-up (it drops to the project owner's user) and `no-new-privileges`.
- **Where the secrets live.** Both WireGuard private keys are in `generated/state.json`, and the edge's keys are also in the rendered edge bundle. The UI's password hash, its certificate and key, the SSH deploy key it makes for the VPS, and its history are in `web-data`. Anyone who can read these has what the UI has, so treat `generated/` and the `web-data` volume like the keys they hold, and keep them out of backups you don't trust. The edge's keys appear in the browser only on the manual install path, only after the user asks, and only to a signed-in session.
- **The setup code.** On first start, and after `web reset-password`, the UI prints a one-time code to its log (`docker compose logs hearthgate`). `web-data` holds only the code's hash. The first right guess uses it up, and wrong guesses back off like wrong passwords. So claiming the UI needs the ability to read the server's logs or run `docker compose exec`, and each start while nobody has claimed it prints a new code. Whoever enters a valid code first chooses the password, so don't expose the port to a network you don't trust before claiming it.
- **Sessions.** The cookie is `__Host-` prefixed, `Secure`, `HttpOnly` and `SameSite=Strict`. Sessions end after an hour idle or twelve hours in all, when the password changes and on reset. The server keeps only a hash of each token. Every change needs a CSRF token and a same-origin request. The Content-Security-Policy allows no inline script or style. HSTS is sent only with a certificate you provide yourself.
- **Reaching the VPS.** With SSH on, the UI signs in with its own key in `web-data`, never your agent or `~/.ssh`, unless you uncomment the `~/.ssh` mount, which exposes those keys to anything that compromises the UI. A host key is trusted only after the user compares its fingerprint.
- **The traffic log's field filter.** With `monitoring.traffic` on, Caddy writes a JSON access log to the `caddy-logs` volume, which the UI mounts read-only. The Caddyfile's `filter` encoder deletes the visitor's address, port and client address, the URI, all request headers, the TLS details and all response headers before a line is written. What stays is the time, the hostname, the method, the status, the response size and the duration. The UI reads each line into a fixed structure, skips lines that are too long or not JSON, drops hostnames you don't publish, and keeps only per-minute counts. The probe's own requests are not logged. With the setting off no log is written.

## Supported versions

Fixes are made on the latest release only.
