# Security policy

Hearthgate exists to keep a low-trust server from reaching into a home network, so a flaw in that boundary is the most serious kind of bug this project can have.

The code is written with AI, and the security reviews so far were done with AI too. No independent person has audited it. The [README](README.md#how-this-started-and-how-it-uses-ai) says what is checked, and how.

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
- reading or altering the contents of published HTTPS traffic, other than with a certificate the VPS got for itself (see "Out of scope")
- obtaining home's TLS private keys, the home WireGuard key, or Hearthgate's settings beyond what the edge's files hold (agents' names, targets and ports)
- changing which services are published or which agent ports home will connect to
- getting Hearthgate to do anything at home through what the VPS returns: SSH output, logs, checksums, check results or the answer on port 45899

Also in scope:

- a published app on `hearthgate-dmz`, or a hub on `hearthgate-mgmt`, reaching anything beyond what its network is for: the tunnel, anything on the edge but the configured agents (every hub on `hearthgate-mgmt` reaches all of them), or the UI through its `hearthgate-mgmt` address
- any value from the settings, the UI's forms or a restored backup escaping its grammar into a rendered file (`wg0.conf`, its rules, `caddy.json`, `nginx.conf`, the edge `compose.yml`) or into a command run over SSH, and in particular any value from the settings reaching `PostUp`

The web UI (port 8484 at home, and the optional plain HTTP port for a reverse proxy) is in scope too:

- signing in, or claiming the UI with the setup code, without the password or the code; getting past the backoff, or a session that outlives its timeouts, a password change or `hearthgate reset-password`
- CSRF: making a signed-in browser change something from another site
- output from the VPS, Caddy's TLS and ACME logs or DNS reaching the UI's pages as anything but escaped text, or causing anything but wrong status
- the live updates (server-sent events) delivering one session's data to another, or to no session, and any key or other secret in them
- the edge's private or preshared key, or any key Hearthgate holds, in a response to anyone who is not signed in, or shown without the user asking; any secret in the support bundle
- a backup that can be read, or changed without the restore noticing, without its passphrase
- Hearthgate writing outside its own volume and the two config volumes, or following a link out of them

Out of scope, because the design accepts them (see the README's security model):

- whoever controls Hearthgate controlling home WireGuard's firewall, and through it reaching `hearthgate-dmz` and `hearthgate-mgmt`: home WireGuard runs the `PreUp` line Hearthgate writes as root
- whoever controls the VPS getting a certificate of their own for a published hostname, because its DNS points there, and reading or changing traffic with it. A CAA record tied to home's ACME account prevents this ([README.md](README.md#lock-certificates-to-home))
- whoever controls the VPS changing plain HTTP on port 80
- apps on `hearthgate-dmz` reaching each other
- Hearthgate's SSH key being root on the VPS: a user in the `docker` group is
- the VPS dropping, delaying or observing the metadata of traffic
- the VPS forging the client address that home logs and apps receive in `X-Forwarded-For`
- the VPS returning false data from agents
- an attacker who already has the UI's password, a root shell on the home server, the contents of the `hearthgate` volume, or a backup and its passphrase
- apps reaching the UI's published port through the Docker host (optional `iptables` and `nft` rules for the host are in [README.md](README.md#keep-apps-away-from-the-ui))
- vulnerabilities in the apps you publish, or in the upstream software Hearthgate runs (linuxserver/wireguard, Caddy, nginx), unless Hearthgate's configuration makes them reachable where they otherwise would not be

## What Hearthgate can and can't do

Hearthgate is the one Hearthgate-built container, and the one long-running program that listens on the home network, so this is what its design allows.

- **It runs** as user 65532 with no capabilities, a read-only root filesystem and `no-new-privileges`, from a `FROM scratch` image: one static binary and CA certificates, with no shell and no other program. It runs no outside program, and it has no Docker socket, so it can't start containers or choose their images, capabilities or mounts.
- **It can write** its own volume (`/data`: settings, keys, password hash, certificate, ACME account address, history) and the two config volumes, `wireguard` (home's `wg0.conf` and rules) and `caddy` (`caddy.json`). Home WireGuard and Caddy mount theirs read-only. Every file is written to a temporary file in the same directory and renamed into place; a start removes any temporary file an interrupted write left. It also mounts Caddy's `caddy-logs` volume read-only (`caddy-logs:/caddy-logs:ro`) to report why a certificate failed and which ACME account Caddy uses; Hearthgate treats those logs as untrusted (checking that each is a regular file and not a symlink, reading only a size-capped tail, and keeping only cleaned, capped strings for configured hostnames and an account address that passes a strict grammar). While **Settings → Monitoring** counts requests, which is off by default, Caddy also writes a line there for each request to a published hostname, without the visitor's address, the page or any header, only a mark when the page is on a fixed list that scanners ask every site for; Hearthgate reads each line as untrusted too, and keeps only counts per hostname and minute. It has no access to `caddy-data`.
- **It controls home WireGuard's firewall.** Home WireGuard runs `wg0.conf`'s `PreUp` as root with `NET_ADMIN`, before the tunnel is up; if the rules don't load, the tunnel stays down. `PreUp` is a fixed line, `iptables-restore --noflush` on the rules file, with no value from the settings in it; the rules hold only fixed addresses and ports, with no value from the settings. This is accepted by design: a compromised Hearthgate is a compromised home firewall.
- **Where the secrets live.** Both WireGuard private keys and the preshared key, the SSH key for the VPS and its pinned host key, the password hash, the setup code's hash and the UI's certificate key are in the `hearthgate` volume. Home's WireGuard private key and the preshared key are also in the `wireguard` volume, in `wg0.conf`, and Caddy's certificate keys and ACME account are in `caddy-data`. The edge's keys are also in the edge's files. Treat these volumes and backups like the keys they hold. A backup opened for a restore waits for the confirmation in memory only, for the session that opened it and for 5 minutes at most. The edge's keys appear in the browser only on the manual path, only after the user asks, and only to a signed-in session.
- **The setup code.** On first start, and after `docker compose exec hearthgate hearthgate reset-password`, the UI prints a one-time code to its log. The volume holds only the code's hash. The first right guess uses it up. It holds 80 random bits, so wrong guesses aren't slowed down: the right code always works, whatever the sign-in backoff says. Whoever enters a valid code first chooses the password, so don't expose the port to a network you don't trust before claiming it.
- **Sessions.** The cookie is `__Host-` prefixed, `Secure`, `HttpOnly` and `SameSite=Strict`. Sessions end after an hour idle or twelve hours in all, when the password changes and on reset; the browser that changes the password goes on with a new session of the same age. The server keeps only a hash of each token. A session works only from the address that signed in, with IPv6 counted by its /64 network, so a browser that changes networks signs in again. Devices that share an address, such as those behind one NAT or on one IPv6 network, aren't told apart, and on Docker Desktop all clients share one address. Every change made while signed in needs a CSRF token and a same-origin request; signing in and claiming the UI need a same-origin request. Browsers send cookies to every port on the same host, so give the UI a hostname or address that no other HTTPS service uses. The Content-Security-Policy allows no inline script or style. The page's script can't read the session cookie; it writes one cookie of its own, `hg-tz`, the name of the browser's time zone, which Hearthgate uses only to write times and only if it is a zone it knows.
- **The sign-in backoff.** Wrong passwords back off per address under a global ceiling. Signing in gives the browser a second cookie, kept for 90 days, that marks it as a known device. It isn't a sign-in: it gives that browser a backoff of its own, so wrong passwords from elsewhere don't keep it waiting. A password change or reset makes every other browser unknown. If a browser that isn't known is kept waiting, use a known one, or `docker compose exec hearthgate hearthgate reset-password` and the setup code.
- **The plain HTTP port.** Off unless `HEARTHGATE_HTTP_PORT` is set, for a reverse proxy at home that serves the UI over HTTPS. It isn't published on the host, and connections from `hearthgate-dmz` and `hearthgate-mgmt` are reset there as on 8484. Nothing the proxy reports is trusted: forwarded addresses are ignored, so everyone behind the proxy is one client for the sign-in backoff and for the address a session is tied to. That sharing, and the unencrypted hop on the network the proxy and Hearthgate share, are known limits of the option.
- **Reaching the VPS.** With SSH on, Hearthgate signs in with its own ed25519 key, never yours. On first contact Hearthgate pins the VPS's host key automatically and shows its fingerprint; any later change to a pinned key stops every SSH connection and asks the user to compare fingerprints before trusting the new key. The pin belongs to the host and port: after a change of either, the next connection is a first contact again. The user, host, port and edge directory pass their grammars before any connection, the directory is quoted in every command, and file names come only from a fixed list. That key is root on the VPS through Docker. Every command has a time limit (2 minutes for a question, 15 for one that pulls images or starts containers), a running operation can be cancelled, and turning SSH access off cancels one that uses SSH and closes the connection.
- **CAA records.** With Let's Encrypt certificates (not its practice service), Hearthgate looks up each published hostname's CAA records and its parent domains' through the container's DNS server: every four hours in the background once a hostname is locked to home, every 10 to 30 minutes until then or while a lookup fails, when a hostname's page opens, and when you ask for it. So that DNS server, and those it asks, see the names you publish. The answers aren't authenticated, so they are only shown, escaped and capped. They decide one thing: when Caddy's retries are stuck at Let's Encrypt's practice service, a right record lets Hearthgate ask Caddy to start over, with the same limits as its other automatic retries.
- **Backups** are sealed with PBKDF2-SHA256 and AES-256-GCM under a passphrase of at least 12 characters. A wrong passphrase, a damaged, cut-short, newer or oversized file each fail before anything is written.
- **The update check** is off by default. When on, it asks `api.github.com` for the latest release once a day and at each start, again after an hour if that fails, sends nothing about the install and installs nothing.

## Supported versions

Fixes are made on the latest release only.
