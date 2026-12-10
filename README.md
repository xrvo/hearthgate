<p align="center"><img src="docs/logo.svg" width="96" height="96" alt=""></p>

<h1 align="center">Hearthgate</h1>

<p align="center"><strong>A self-hosted tunnel for people who don't trust their VPS.</strong></p>

<p align="center">
  <a href="https://hearthgate.io">Website</a> ·
  <a href="https://hearthgate.io/docs/quick-start/">Quick start</a> ·
  <a href="https://hearthgate.io/docs/">Docs</a> ·
  <a href="https://hearthgate.io/docs/concepts/security-model/">Security model</a>
</p>

> [!WARNING]
> **Early release.** Hearthgate is under active development, with large breaking changes. Features, the compose
> file and stored data may change between releases with no upgrade path. Pin a version tag and expect to reinstall.

Tools like Pangolin, Cloudflare Tunnel and most reverse-proxy-on-a-VPS setups share one design choice: TLS ends on the cloud server, and the cloud server decides what it can reach inside your network. Whoever controls that server (a provider, an attacker, a bad image update) can read your logins and reconfigure its way further in.

Hearthgate turns that around. The VPS is a dumb pipe that forwards encrypted traffic. Your home server holds the TLS keys, the firewall policy and the settings.

| If the VPS is compromised… | Typical VPS tunnel | Hearthgate |
|---|---|---|
| Can it read your traffic and passwords? | Yes | No, ciphertext only |
| Does it hold your TLS keys? | Yes | No |
| Can it change what's exposed? | Yes | No, the settings live at home |
| What can it reach at home? | Whatever it's configured to | Two ports: Caddy's 443 and 80 |

![Visitors connect to the low-trust VPS on ports 443 and 80. Edge nginx passes the TCP stream, still encrypted, to edge WireGuard, which forwards it through the tunnel that home dialled. Home WireGuard forwards it to Caddy, which terminates TLS and routes to your apps on hearthgate-dmz. Monitoring hubs on hearthgate-mgmt reach agents on the VPS through the gateway. Hearthgate, the web UI on hearthgate-lan and hearthgate-mgmt, writes the WireGuard and Caddy configs, probes the path and, if SSH is on, installs and updates the edge.](docs/architecture.svg)

## What you get

- **Public HTTPS for home services** with automatic certificates and no DNS API token.
- **No inbound ports at home.** Home dials out, so it works behind CGNAT.
- **Managed from a web UI at home.** Setup, publishing, agents, the edge, backups and a dashboard that shows whether each hostname works, checked from home. There is no config file to edit by hand and nothing in either compose file to change.
- **Stock images.** Both sides run `linuxserver/wireguard` and the official Caddy and nginx images. The only Hearthgate image is the web UI, which writes their configs.
- **Safe-direction monitoring.** Home pulls from agents running on the VPS; the VPS never pushes into home.
- **Plain Docker Compose.** Your containers join a network and need no special modes or capabilities.

## What you give up

Hearthgate is deliberately small. The web UI is for you, the owner, with one password: it has no accounts for visitors, no login or SSO layer in front of your apps and no user management. If you want those and are comfortable trusting your VPS, Pangolin is a good choice.

## Requirements

- At home: Linux with kernel 5.6+ (built-in WireGuard) and Docker 28.1 or newer with Compose v2. The home compose file sets `gw_priority` and `interface_name`, which older engines don't know.
- A VPS with a public IP, kernel 5.6+, Docker with Compose 2.17 or newer, and `443/tcp`, `80/tcp` and `51820/udp` open.
- A DNS record for each hostname you publish, pointing at the VPS.
- Optional: an SSH user on the VPS that can run `docker`, so the UI installs and updates the edge for you. Without it you copy the edge's files yourself.
- A browser on your home network, for the web UI.

**Tested on:** a Linux Docker engine (29.10.1) with the iptables firewall backend and with Docker's nftables firewall backend, including a Docker daemon restart, and on Docker Desktop 4.102 for Mac on Apple Silicon (engine 29.10.1), by the end-to-end test (the nftables backend and the restart in a Docker-in-Docker sandbox, `tests/e2e/dind.sh`). **Not yet tested:** Docker Desktop on Windows or Intel Macs, rootless Docker, a real VPS provider's port publishing, and a host reboot. Reports are welcome.

## Quick start

On your **home server**, in a directory of its own:

```sh
wget https://github.com/xrvo/hearthgate/releases/latest/download/docker-compose.yml
docker compose up -d
docker compose logs hearthgate       # the certificate fingerprint and a one-time setup code
```

There is nothing to clone, build or edit: the compose file runs `linuxserver/wireguard`, Caddy and `ghcr.io/xrvo/hearthgate`.

1. Open `https://<your home server>:8484`. The UI makes its own self-signed certificate, so the browser warns once: check that the fingerprint it shows matches the one in the log, then continue.
2. Enter the setup code and choose a password. The code works once.
3. Run the setup wizard. It asks where your VPS is (its IP address or hostname, and the tunnel's UDP port), the first hostname to publish and the home container it should reach, and which certificate authority to use. It checks DNS for the hostname, and recommends Let's Encrypt when it points at the VPS and self-signed certificates until then. **Generate** makes both WireGuard key pairs and writes home's files.
4. Restart home's WireGuard once, as the wizard says. It started before Hearthgate wrote its `wg0.conf` and doesn't notice the file until it restarts:

   ```sh
   docker compose restart wireguard
   ```

5. Install the edge, **over SSH, from here** or by copying the files yourself (see [The VPS](#the-vps)). The wizard watches from home and moves on once the edge answers.

The wizard's first step can also restore an encrypted backup instead (see [Backup and restore](#backup-and-restore)).

The UI's port is open to everything that can reach your home server on it, and it is not meant for the internet. Keep it to your home network and don't forward it. If you forget the password:

```sh
docker compose exec hearthgate hearthgate reset-password
```

prints a new setup code.

## The VPS

The VPS needs Docker with Compose, and `443/tcp`, `80/tcp` and `51820/udp` open in its firewall and at its provider. Hearthgate keeps the edge in one directory there (`~/hearthgate` by default) holding four files:

| File | What it is |
|---|---|
| `compose.yml` | The edge stack: `wireguard` and `nginx`, stock images, the same tags as at home |
| `wireguard/wg0.conf` | The edge's tunnel, with its private key and the preshared key |
| `wireguard/edge-noflush.rules` | The edge's firewall and forwarding rules |
| `nginx/nginx.conf` | The TCP pass-through for 443 and 80, and one relay per agent |

None of them holds a published hostname, a home container name or a certificate.

### Over SSH (recommended)

Make a user for Hearthgate in the `docker` group:

```sh
sudo useradd -m -s /bin/sh -G docker hearthgate
```

In the wizard, or on the Edge page under **Set up SSH access**, give that user and the VPS's address. Hearthgate makes an ed25519 key of its own, kept in its volume, and shows the command that adds its public half to the user's `authorized_keys`. **Test connection** then shows the VPS's host key fingerprint: compare it with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the VPS and choose **It matches: trust it**. Hearthgate pins that key and refuses to connect if it changes.

A user in the `docker` group is root on the VPS in all but name, so this key is too. See the [security model](#security-model).

Before installing, Hearthgate checks that SSH works, that Docker and Compose answer, and that nothing else holds 443, 80 or the WireGuard port. After that it sends only the files that differ and runs only what they need: `docker compose up -d` for the compose file, `docker compose restart wireguard` for the tunnel's files (the tunnel drops for a few seconds), and `nginx -t` then `nginx -s reload` for `nginx.conf`. A refused `nginx -t` stops before the reload and puts the old file back.

With SSH on, the Edge page also starts, stops and restarts the edge, shows its containers and logs (**Follow** streams them), and **Run all checks** tests the VPS, the agents and, from the edge, that only home's 443 and 80 answer through the tunnel. If someone edits the files on the VPS, the Edge page says so and offers **Update the edge to match**.

### Copying the files yourself

Choose **I'll copy the files over myself** in the wizard. Hearthgate then never connects to the VPS. Download `hearthgate-edge.tar.gz` from the wizard or the Edge page, copy it to the VPS and run, as a user that can run `docker`:

```sh
mkdir -p ~/hearthgate && chmod 700 ~/hearthgate && tar -xpzf hearthgate-edge.tar.gz -C ~/hearthgate
cd ~/hearthgate
docker compose up -d --remove-orphans
```

The archive holds the edge's private key: keep it out of shared folders and delete it once unpacked. When a later change touches the edge, Apply lists the changed files and the commands to run, and the Edge page says "The edge needs updating" until you choose **Mark it done**.

## Publishing an app

Add the network to the app's container in its own compose file. Its database and other containers stay private.

```yaml
services:
  immich-server:
    networks: [default, hearthgate-dmz]

networks:
  hearthgate-dmz: { external: true }
```

Then add the hostname on the **Hostnames** page, with the container's name and port (`immich-server:2283`). Changes wait in a tray until you open **Review**, which lists the files each change writes and the command it needs; **Apply** writes them. Caddy reloads its file by itself, so publishing needs no restart and no change on the VPS.

Apps see requests arriving from Caddy, `10.210.1.3`, with the visitor's address in `X-Forwarded-For`. If your app has a "trusted proxies" setting, add that address. Uploads go through as raw TCP on the VPS, so it puts no size cap on large videos.

## Monitoring agents

Hubs at home reach agents on the VPS through the tunnel. Each agent gets a port between 45800 and 45898 (45899 is Hearthgate's own), and hubs connect to `gateway:<port>` from `hearthgate-mgmt`. Adding or removing an agent changes only edge nginx's file: no restart at home and no tunnel drop.

The example uses [Beszel](https://beszel.dev), but any hub-and-agent tool where the hub connects to the agent works the same way.

**On the VPS**, run the agent on `hearthgate-edge`:

```yaml
services:
  beszel-agent:
    image: henrygd/beszel-agent
    environment:
      LISTEN: 45876
      KEY: "<public key shown by your Beszel hub>"
    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
    networks: [hearthgate-edge]

networks:
  hearthgate-edge: { external: true }
```

**In the UI**, on the **Agents** page, add an agent with the target `beszel-agent:45876` and a port for hubs, say 45800, and apply.

**At home**, run the hub on `hearthgate-mgmt`:

```yaml
services:
  beszel:
    image: henrygd/beszel
    volumes: ["./beszel_data:/beszel_data"]
    networks: [default, hearthgate-mgmt]
    ports: ["8090:8090"]

networks:
  hearthgate-mgmt: { external: true }
```

In the hub, add a system with host `gateway` and port `45800`. Leave the agent's `HUB_URL` and `TOKEN` unset: those make the agent dial the hub, which is the direction Hearthgate blocks. On a Docker network the agent reports the container's network traffic, not the host's; CPU, memory, disk and container stats are unaffected.

**An agent on the VPS host itself** (not in a container) has the target `host:<port>`, which reaches the host at `10.211.0.1`. If the host's firewall drops incoming traffic by default, allow the edge network to that port; the Edge page's checks show the rule when they time out:

```sh
sudo iptables -I INPUT -s 10.211.0.0/24 -p tcp --dport <port> -j ACCEPT
```

## Status and troubleshooting

The Dashboard answers one question: can a visitor reach each hostname, and if not, which hop is broken. Everything it measures is measured at home.

- **The tunnel.** Every 10 seconds Hearthgate opens port 45899 through the tunnel, where edge nginx answers with a hash of the files it runs. This probe also keeps the tunnel's handshake fresh.
- **Agents.** Every 30 seconds Hearthgate connects to each agent's port the way a hub would.
- **Hostnames.** Every minute by default (30 s or 5 min in **Settings → Monitoring**), Hearthgate looks up each hostname, connects to the VPS, completes a TLS handshake and, unless you choose handshake-only, sends `HEAD /` with the User-Agent `Hearthgate-probe/<version>`. A 405 from your app counts as up.
- **The edge poll**, with SSH on only (every 5 minutes by default): container states, the tunnel's handshake, the files' checksums and the image tags.
- **History** is kept in Hearthgate's volume: one-minute detail for 48 hours, then hourly figures and the activity log for 90 days (30 if you choose).

What the tunnel probe's result means, as the Dashboard and Edge page say it:

| The Dashboard says | What happened | What to do |
|---|---|---|
| The tunnel is up | The edge answered with the hash of the files Hearthgate generated | Nothing |
| The edge runs older files | The tunnel is up, but the edge runs files from before the last change | Update the edge, or copy the files it lists |
| No tunnel to the edge | The probe got no answer: the edge is stopped, the VPS's address changed, or UDP 51820 is blocked | With SSH on, the page narrows it down: **Install the edge files**, **Start the edge**, or "Home can't reach the edge" |
| Home WireGuard has no tunnel interface | The probe was refused at once, usually after a bad `wg0.conf` | `docker compose logs --tail 50 wireguard`, then `docker compose restart wireguard` |
| The VPS's address changed from A to B | The VPS's hostname now resolves elsewhere | Hearthgate has rewritten `wg0.conf`; run `docker compose restart wireguard` |

An agent reads **Answering** when it answers, **Down** when edge nginx can't reach it (with SSH on, the **Agents** page runs an edge check and shows why, along with any host firewall rule it needs), and **Not on the edge yet: apply it** when the edge has no relay for its port yet.

**When to run `docker compose restart wireguard` at home:** once after the wizard, after a restore, when the VPS's address changes, and whenever Review or Apply says a change needs it. Hearthgate can't run it itself: it has no Docker socket.

**If apps can reach the UI.** Docker publishes the UI's port on the host, and containers on `hearthgate-dmz` and `hearthgate-mgmt` can reach it through the host's address. Every 5 minutes Hearthgate tries that from its own address on `hearthgate-mgmt`, and if it connects, the Dashboard shows the rule that blocks it. Run it on the Docker host and save it with your system's iptables persistence:

```sh
iptables -I DOCKER-USER -s 10.210.1.0/24,10.210.2.0/24 -p tcp -m conntrack --ctorigdstport 8484 --ctdir ORIGINAL -j DROP
```

With Docker's nftables firewall backend (`"firewall-backend": "nftables"` in `daemon.json`) there is no `DOCKER-USER` chain and that command fails. Add this table of your own instead (the Dashboard gives these commands too); a drop in it holds whatever Docker's own tables accept (tested with Docker 29.10.1):

```sh
nft add table ip hearthgate
nft add chain ip hearthgate forward '{ type filter hook forward priority filter; policy accept; }'
nft add rule ip hearthgate forward ip saddr '{ 10.210.1.0/24, 10.210.2.0/24 }' meta l4proto tcp ct original proto-dst 8484 ct direction original drop
```

To keep it across reboots, save `nft list table ip hearthgate` in your system's nftables configuration with `table ip hearthgate` and `flush table ip hearthgate` above it (so reloads replace rather than duplicate the rule, without a `flush ruleset` that would also remove Docker's tables). Docker Desktop has no host firewall to add it to: there, keep apps you don't trust off both networks. Desktop also routes between its networks, so an app on mgmt reaches the UI at Hearthgate's address on `hearthgate-lan` too (on Linux, Docker keeps its networks apart). The check assumes the UI is published on 8484.

**For a bug report,** **Settings → Support bundle** downloads one `.tar.gz` in place of a shell (the Hearthgate image has none). Every secret in it reads `<redacted>`, but it holds your hostnames, the VPS's address and recent activity: read it before you share it.

## Backup and restore

**Settings → Backup** downloads one file holding the settings, both tunnel keys, the SSH key and the VPS's pinned host key, encrypted with a passphrase of at least 12 characters (PBKDF2-SHA256 and AES-256-GCM). It leaves out the password, the UI's certificate, the monitoring settings and the history.

To restore, on a fresh install or over an existing one, choose **Restore from a backup** in the wizard's first step or in Settings. Hearthgate writes home's files from it; run `docker compose restart wireguard` as it says. Because the keys are the same, the edge keeps working without a reinstall.

## Upgrading

Releases are published as `ghcr.io/xrvo/hearthgate:<version>` for `amd64` and `arm64`. To upgrade, change the tag on the `hearthgate` service's `image:` line in `docker-compose.yml` (or download the release's compose file in its place), then:

```sh
docker compose pull
docker compose up -d
```

If the new release changes any home or edge file, the tray shows it; **Review** and **Apply** write them and, with SSH on, update the edge. Your settings, keys and history survive in the `hearthgate` volume.

The WireGuard, Caddy and nginx images are pinned at the level where upstream ships only fixes, so `docker compose pull && docker compose up -d` brings their bug and security fixes. On the VPS, run the same two commands in the edge directory.

**Settings → Update check** asks GitHub (`api.github.com`) once a day whether a newer release is out. It is off unless you turn it on, sends nothing about your install and installs nothing.

## How it works

```
 Internet ─443/80─► edge nginx ──PROXY──► edge WireGuard ══ tunnel ══► home WireGuard ──► Caddy ──► apps on hearthgate-dmz
 hubs on hearthgate-mgmt ──► gateway:45800–45898 (home WireGuard) ══ tunnel ══► edge WireGuard ──► edge nginx ──► agent
 LAN ──8484──► hearthgate (on hearthgate-lan and hearthgate-mgmt): the UI, writes every config, probes the path
```

- **Each WireGuard container is a small router.** Its `wg0.conf` loads Hearthgate's rules into chains of its own with `iptables-restore --noflush`: forwarding (DNAT and SNAT) for the paths above and nothing else, default-deny everywhere else.
- **Edge nginx** passes 443 and 80 through untouched, with a PROXY protocol header carrying the visitor's address, and relays each agent port to its agent by name.
- **Caddy** terminates TLS and routes by hostname. It trusts PROXY headers only from home WireGuard, and reloads its config by itself (`--watch`). Certificates use the TLS-ALPN-01 or HTTP-01 challenge, which both pass through the edge.
- **Hearthgate** (the `hearthgate` service) generates both WireGuard key pairs, writes home's `wg0.conf`, its rules and Caddy's `caddy.json` into volumes the other containers mount read-only, and writes the edge's files over SSH or for you to copy. Home's `Endpoint` holds the VPS's IP, which Hearthgate resolves and follows if it changes. Hearthgate can't start containers or choose their images, capabilities or mounts: it has no Docker socket.
- **Fixed addresses.** `hearthgate-dmz` is `10.210.1.0/24` and `hearthgate-mgmt` `10.210.2.0/24`; Docker gives your containers addresses only from the upper half of each, so nothing can take home WireGuard's `.2` or Caddy's `10.210.1.3`. The edge network `hearthgate-edge` is `10.211.0.0/24`, and the tunnel `10.210.0.0/30`.

### Configuration

The UI saves its settings as `hearthgate.yml` in the `hearthgate` volume. The Hostnames, Agents, Edge and Settings pages edit it; **Settings → See hearthgate.yml** shows the file read-only, along with Undo/Discard for pending edits and Adopt if the file was edited outside the UI. Ports 443 and 80 on the VPS are fixed, and so are the networks and addresses above.

| Key | Default | Description |
|---|---|---|
| `edge.address` | required | Public IP or hostname of the VPS |
| `edge.wireguard_port` | `51820` | Public UDP port for the tunnel |
| `edge.ssh.user` | none | SSH user on the VPS; `edge.ssh` turns SSH access on (set on the Edge page) |
| `edge.ssh.host` | `edge.address` | SSH host when it differs from `edge.address` |
| `edge.ssh.port` | `22` | SSH port |
| `edge.ssh.dir` | `hearthgate` | Edge directory on the VPS, relative to the SSH user's home |
| `publish` | none | Map of public hostname → `container:port` on `hearthgate-dmz` |
| `agents` | none | Map of name → `target` (`container:port` on `hearthgate-edge`, or `host:port`) and `port` (the port for hubs, 45800–45898) |
| `tls.ca` | `letsencrypt` | `letsencrypt`, `letsencrypt-staging`, or `internal` (self-signed, for testing) |
| `tls.email` | none | Contact address given to the certificate authority |

## Security model

**If the VPS is compromised, the attacker can:**

- Take your services offline or drop connections
- See connection metadata: client IPs, timing and volume
- Forge the client IP that home logs
- Send traffic to Caddy's ports 443 and 80, the same as anyone on the internet
- Feed false data to your monitoring hubs through the agents

**The attacker cannot:**

- Read or modify traffic contents (TLS ends at home)
- Obtain your TLS keys or your settings
- Reach any other port, container or host on your home network
- Change what is published or reachable

**Hearthgate is the most trusted thing at home.** Home WireGuard runs the `PostUp` line of the `wg0.conf` Hearthgate writes, as root with `NET_ADMIN`. So whoever controls Hearthgate controls home WireGuard's firewall, and from there can reach everything on `hearthgate-dmz` and `hearthgate-mgmt`. Hearthgate's volume also holds both tunnel keys and, with SSH on, the SSH key to the VPS, which is root there through Docker. This is accepted by design: guard the UI's password, keep its port on your LAN, and treat the `hearthgate` volume and backups like the keys they hold.

To keep that boundary small, every value from the settings is checked against a strict grammar before it reaches a rendered file, `PostUp` holds no value from the settings at all, and no value from the settings reaches a command run over SSH unchecked. Rendering is deterministic and tested with hostile values.

**What each container may do:**

| Container | Runs as | Capabilities | Writes |
|---|---|---|---|
| home `wireguard` | root | `NET_ADMIN` only | nothing; its volume is read-only |
| `caddy` | root | none | its certificates (`caddy-data`) and `caddy-config`; Hearthgate's config volume (`caddy`) is read-only |
| `hearthgate` | 65532 | none | its own volume and the two config volumes; no Docker socket, no shell in the image |
| edge `wireguard` | root | `NET_ADMIN` only | nothing; its directory is read-only |
| edge `nginx` | root, workers as `nginx` | `CHOWN`, `SETUID`, `SETGID` | nothing; its directory is read-only |

Every service has a read-only root filesystem, `no-new-privileges`, a PID limit and capped logs, and each compose line that takes a power away or gives one back says why.

**The firewalls.** Home forwards only tunnel traffic to Caddy's 443 and 80, and hub traffic from `hearthgate-mgmt` to the agent ports, and only for flows its own rules created; nothing else from the tunnel reaches home. The edge forwards only nginx's traffic to home's 443 and 80, and the tunnel's agent traffic to nginx; agents and nginx can't send anything into the tunnel.

**What you are trusting:** the images the stacks run, and their publishers: linuxserver.io for `linuxserver/wireguard`, and the official Caddy and nginx images; your kernel's WireGuard; and the Hearthgate image. You can check that a Hearthgate image was built by this repository's release workflow from its source:

```sh
gh attestation verify oci://ghcr.io/xrvo/hearthgate:0.2.0 --owner xrvo
```

### The web UI

Sign-in is one password, chosen with a one-time code that only someone who can read the server's logs gets. Sessions last an hour idle and twelve hours at most, wrong passwords back off (per address, under a global ceiling; on Docker Desktop all clients share one address), every change needs a CSRF token and a same-origin request, and the page allows no inline script. The UI's certificate is its own, self-signed and fingerprinted in the log.

- **It refuses connections from `hearthgate-mgmt` and `hearthgate-dmz`,** so hubs, agents and apps can't reach the sign-in page directly. Through the host's published port they can: see [If apps can reach the UI](#status-and-troubleshooting).
- **With SSH on,** it controls the VPS through its own key. **Without SSH,** it holds no credential for the VPS.
- **On the manual path** the browser shows the edge's private key and preshared key only when you ask, only to a signed-in session, and never cached. The home private key is never shown.
- **The VPS is hostile to the UI too.** Edge logs, check results and SSH errors are shown as escaped text, stripped of control codes, cut to a length and never acted on.
- **Let's Encrypt publishes your hostnames.** Every certificate goes into public Certificate Transparency logs. Self-signed (`internal`) publishes nothing, but every browser warns until you install Caddy's root certificate, and many phone apps refuse it.

**Out of scope:** vulnerabilities in the apps you publish. Hearthgate keeps them on an isolated network but does not add authentication in front of them.

Report security issues privately; see [SECURITY.md](SECURITY.md).

## Limitations

- **IPv4 inside the stacks.** Visitors arriving at the VPS over IPv6 are served, but home sees the VPS's Docker address in place of theirs.
- **A changed VPS address needs one restart.** Hearthgate notices, rewrites `wg0.conf` with the new IP, and asks you to run `docker compose restart wireguard`.
- **"Applied" means written for Caddy.** Caddy has no admin API here, so the UI can't confirm it loaded a config; a config it refused shows up as failing hostname probes.
- **No wildcard certificates.** Each published hostname gets its own certificate.
- **HTTP services only.** Raw TCP and UDP publishing are on the roadmap.
- **One edge.** A deployment has a single VPS.

## Alternatives

| | TLS ends at | Policy lives at | Good fit when |
|---|---|---|---|
| **Hearthgate** | Home | Home | You want a public endpoint and don't trust the VPS |
| Pangolin | VPS | VPS | You want visitor-facing auth and user management, and trust the VPS |
| Cloudflare Tunnel | Cloudflare | Cloudflare | You're fine with a third party seeing traffic |
| Tailscale / Headscale / NetBird | n/a | Control plane | You need private access between many devices |
| frp / rathole | Your choice | Split | You want to hand-wire individual ports |

## FAQ

**Does it work behind CGNAT or with a dynamic home IP?**
Yes. Home initiates the tunnel, so its address doesn't matter. If you restrict `51820/udp` on the VPS firewall to your home IP, you'll need to update that rule when the IP changes.

**Why not discover services from Docker labels?**
That needs the Docker socket, which would let whoever controls Hearthgate start any container as root. Hostnames are added in the UI instead.

**Can I use my existing reverse proxy?**
Not in Caddy's place. You can put it behind Caddy as a published target.

**Can I add login or SSO in front of an app?**
Run your auth proxy at home on `hearthgate-dmz` and publish that instead of the app.

**Can I try it before pointing DNS at the VPS?**
Choose self-signed certificates (`internal`), or Let's Encrypt's staging service to rehearse issuance without using up rate limits.

**Do I need a DNS API token?**
No. Certificates use the TLS-ALPN-01 or HTTP-01 challenge, which pass through the edge. The only DNS you need is a record for each hostname, pointing at the VPS.

**Can I use Cloudflare's proxy (the orange cloud) in front?**
No. A proxying CDN ends TLS itself, which is what Hearthgate avoids, and the certificate challenge would not reach home. Set the records to DNS only.

More in the [FAQ](https://hearthgate.io/docs/faq/) on the website.

## Roadmap

- [ ] Raw TCP and UDP publishing
- [ ] Wildcard certificates through DNS-01
- [ ] Real visitor addresses for IPv6 clients
- [ ] Multiple edges
- [ ] Optional CrowdSec in front of Caddy

## Development

```sh
go test ./...           # unit tests
bash tests/e2e/run.sh   # both stacks on one Docker host, set up through the UI; needs WireGuard in the kernel
```

The end-to-end test checks the paths that must work and, more importantly, the ones that must not. See [CONTRIBUTING.md](CONTRIBUTING.md).

To run the home stack with your own build, give the image the name `docker-compose.yml` uses, so Compose finds it locally and does not pull the release:

```sh
docker build -t "$(sed -n 's/^ *image: \(ghcr\.io\/xrvo\/hearthgate:.*\)/\1/p' docker-compose.yml)" .
```

## License

[AGPL-3.0-or-later](LICENSE)

Hearthgate is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the [GNU Affero General Public License](LICENSE) for more details.
