# Security policy

Hearthgate exists to keep a low-trust server from reaching into a home network, so a flaw in that boundary is the most serious kind of bug this project can have.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for a suspected vulnerability.

Include what you can of:

- the Hearthgate version or commit, and your `hearthgate.yml` (Settings → See hearthgate.yml) with addresses and hostnames changed
- what an attacker can do, and from where (the internet, the VPS, a published app, a container on one of the Hearthgate networks)
- steps or a script that demonstrates it

You should get a first reply within a week. Please allow time for a fix to be released before publishing details.

## What counts

In scope, assuming the attacker fully controls the VPS:

- reaching anything at home other than Caddy's listeners on ports 443 and 80
- reading or altering the contents of published traffic
- obtaining TLS private keys, the home WireGuard key, or Hearthgate's settings
- changing which services are published or which agent ports home will connect to
- getting Hearthgate to do anything at home through what the VPS returns: SSH output, logs, checksums, check results or the answer on port 45899

Also in scope:

- a published app on `hearthgate-dmz`, or a hub on `hearthgate-mgmt`, reaching anything beyond what its network is for: the tunnel, edge agents it wasn't given, or the UI through its `hearthgate-mgmt` address
- any value from the settings, the UI's forms or a restored backup escaping its grammar into a rendered file (`wg0.conf`, its rules, `caddy.json`, `nginx.conf`, the edge `compose.yml`) or into a command run over SSH, and in particular any value from the settings reaching `PostUp`

The web UI (port 8484 at home) is in scope too:

- signing in, or claiming the UI with the setup code, without the password or the code; getting past the backoff, or a session that outlives its timeouts, a password change or `hearthgate reset-password`
- CSRF: making a signed-in browser change something from another site
- output from the VPS or Caddy's TLS log reaching the UI's pages as anything but escaped text, or causing anything but wrong status
- the live updates (server-sent events) delivering one session's data to another, or to no session, and any key or other secret in them
- the edge's private or preshared key, or any key Hearthgate holds, in a response to anyone who is not signed in, or shown without the user asking; any secret in the support bundle
- a backup that can be read, or changed without the restore noticing, without its passphrase
- Hearthgate writing outside its own volume and the two config volumes, or following a link out of them

Out of scope, because the design accepts them (see the README's security model):

- whoever controls Hearthgate controlling home WireGuard's firewall, and through it reaching `hearthgate-dmz` and `hearthgate-mgmt`: home WireGuard runs the `PostUp` line Hearthgate writes as root
- Hearthgate's SSH key being root on the VPS: a user in the `docker` group is
- the VPS dropping, delaying or observing the metadata of traffic
- the VPS forging the client address that home logs
- the VPS returning false data from agents
- an attacker who already has the UI's password, a root shell on the home server, the contents of the `hearthgate` volume, or a backup and its passphrase
- apps reaching the UI's published port through the Docker host (optional `iptables` and `nft` rules for the host are in [README.md](README.md#keep-apps-away-from-the-ui))
- vulnerabilities in the apps you publish, or in the upstream software Hearthgate runs (linuxserver/wireguard, Caddy, nginx), unless Hearthgate's configuration makes them reachable where they otherwise would not be

## What Hearthgate can and can't do

Hearthgate is the one Hearthgate-built container, and the one long-running program that listens on the home network, so this is what its design allows.

- **It runs** as user 65532 with no capabilities, a read-only root filesystem and `no-new-privileges`, from a `FROM scratch` image: one static binary and CA certificates, with no shell and no other program. It runs no outside program, and it has no Docker socket, so it can't start containers or choose their images, capabilities or mounts.
- **It can write** its own volume (`/data`: settings, keys, password hash, certificate, history) and the two config volumes, `wireguard` (home's `wg0.conf` and rules) and `caddy` (`caddy.json`). Home WireGuard and Caddy mount theirs read-only. Every file is written to a temporary file in the same directory and renamed into place. It also mounts Caddy's `caddy-logs` volume read-only (`caddy-logs:/caddy-logs:ro`) to report why a certificate failed; Hearthgate treats that log text as untrusted (checking that it is a regular file and not a symlink, reading only a size-capped tail, and keeping only cleaned, capped strings for configured hostnames).
- **It controls home WireGuard's firewall.** Home WireGuard loads `wg0.conf`'s `PostUp` as root with `NET_ADMIN`. `PostUp` is a fixed line, `iptables-restore --noflush` on the rules file, with no value from the settings in it; the rules hold only fixed addresses and ports, with no value from the settings. This is accepted by design: a compromised Hearthgate is a compromised home firewall.
- **Where the secrets live.** Both WireGuard private keys and the preshared key, the SSH key for the VPS and its pinned host key, the password hash, the setup code's hash and the UI's certificate key are in the `hearthgate` volume. The edge's keys are also in the edge's files. Treat the volume and backups like the keys they hold. The edge's keys appear in the browser only on the manual path, only after the user asks, and only to a signed-in session.
- **The setup code.** On first start, and after `docker compose exec hearthgate hearthgate reset-password`, the UI prints a one-time code to its log. The volume holds only the code's hash. The first right guess uses it up, and wrong guesses back off like wrong passwords. Whoever enters a valid code first chooses the password, so don't expose the port to a network you don't trust before claiming it.
- **Sessions.** The cookie is `__Host-` prefixed, `Secure`, `HttpOnly` and `SameSite=Strict`. Sessions end after an hour idle or twelve hours in all, when the password changes and on reset. The server keeps only a hash of each token. Every change needs a CSRF token and a same-origin request. The Content-Security-Policy allows no inline script or style. Wrong passwords back off per address under a global ceiling; on Docker Desktop all clients share one address.
- **Reaching the VPS.** With SSH on, Hearthgate signs in with its own ed25519 key, never yours. On first contact Hearthgate pins the VPS's host key automatically and shows its fingerprint; any later change to a pinned key stops every SSH connection and asks the user to compare fingerprints before trusting the new key. The user, host, port and edge directory pass their grammars before any connection, the directory is quoted in every command, and file names come only from a fixed list. That key is root on the VPS through Docker.
- **Backups** are sealed with PBKDF2-SHA256 and AES-256-GCM under a passphrase of at least 12 characters. A wrong passphrase, a damaged, cut-short, newer or oversized file each fail before anything is written.
- **The update check** is off by default. When on, it asks `api.github.com` once a day for the latest release, sends nothing about the install and installs nothing.

## Supported versions

Fixes are made on the latest release only.
