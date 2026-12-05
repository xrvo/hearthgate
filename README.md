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

Hearthgate turns that around. The VPS is a dumb pipe that forwards encrypted traffic. Your home server holds the TLS keys, the firewall policy and the only config file.

| If the VPS is compromised… | Typical VPS tunnel | Hearthgate |
|---|---|---|
| Can it read your traffic and passwords? | Yes | No, ciphertext only |
| Does it hold your TLS keys? | Yes | No |
| Can it change what's exposed? | Yes | No, config lives at home |
| What can it reach at home? | Whatever it's configured to | One port: the gateway's 443 |

![Visitors connect to the low-trust cloud edge on port 443. The edge passes the TCP stream, still encrypted, through a WireGuard tunnel that the home gateway dialled. The high-trust home gateway terminates TLS and routes to your apps. Monitoring hubs at home pull from agents on the edge. The web UI at home, on its own network, serves the LAN over HTTPS, probes your hostnames and, if SSH is set, reaches the edge.](docs/architecture.svg)

> **Status:** early release. Both stacks are covered by an end-to-end test, but the project is new: read the [security model](#security-model) and run `ctl check` before you rely on it.

## What you get

- **Public HTTPS for home services** with automatic certificates and no DNS API token.
- **No inbound ports at home.** Home dials out, so it works behind CGNAT.
- **A web UI at home** for setup and day-to-day control, and a dashboard that shows whether each hostname works, checked from home.
- **One config file,** kept at home, generates both sides. The edge receives only its rendered bundle.
- **Safe-direction monitoring.** Home pulls from agents running on the edge; the edge never pushes into home.
- **Plain Docker Compose.** Your containers join a network and need no special modes or capabilities.

## What you give up

Hearthgate is deliberately small. The web UI is for you, the owner, with one password: it has no accounts for visitors, no login or SSO layer in front of your apps and no user management. If you want those and are comfortable trusting your VPS, Pangolin is a good choice.

## Requirements

- Docker with Compose 2.17 or newer on both machines (`docker compose version`)
- Linux kernel 5.6+ (built-in WireGuard) on both machines
- A VPS with a public IP, and `443/tcp`, `80/tcp` and `51820/udp` open
- A DNS record for each hostname you publish, pointing at the VPS
- To install and control the edge from home (the web UI or `ctl deploy`): SSH access from home to the VPS, as a user who can run `docker`. Without it you copy the edge's files yourself
- A browser on your home network, for the web UI

## Quick start

On your **home server**:

```sh
mkdir hearthgate && cd hearthgate
wget https://github.com/xrvo/hearthgate/releases/latest/download/docker-compose.yml
docker compose up -d                 # starts the home gateway and the web UI
docker compose logs hearthgate       # the certificate fingerprint and a one-time setup code
```

You can also copy [`docker-compose.yml`](docker-compose.yml) from the repository by hand. There is nothing to clone or build: the compose file pulls `linuxserver/wireguard`, the official Caddy and nginx images, and the published `ghcr.io/xrvo/hearthgate` image, which runs the web UI and `ctl`.

Then open `https://<your home server>:8484` (the port is `HEARTHGATE_WEB_PORT`, 8484 unless you set it in `.env`; the UI listens on every interface so your LAN can reach it, and `HEARTHGATE_WEB_BIND` in `.env` narrows that to one address). The UI makes its own self-signed certificate, so the browser warns once: check that the fingerprint it shows matches the one in the log, continue, and enter the setup code to choose a password. The code works once. If you forget the password, `docker compose exec hearthgate web reset-password` prints a new code.

The setup wizard at `/setup` asks for the VPS's address, a first hostname to publish and the home container it should reach, and which certificate authority to use. It checks that DNS for the hostname points at the VPS, and recommends Let's Encrypt when it does and self-signed certificates until then. **Generate** writes `hearthgate.yml` and the keys, and the last step installs the edge, either **over SSH, from here** or by showing you the files to copy to the VPS yourself. The UI then watches from home until the edge connects.

You can keep to the command line instead: `docker compose run --rm ctl init` and the commands below still work, and the UI and `ctl` share the same files. With no `hearthgate.yml` yet, `init` points you at the web UI, or, where there is no terminal to ask on, writes an example for you to edit; a second `init` generates from it.

The file `hearthgate.yml` looks like this:

```yaml
edge:
  address: 203.0.113.5
  ssh: ubuntu@203.0.113.5

publish:
  photos.example.com: immich-server:2283   # public hostname -> home container
```

Installing the edge first checks that the VPS is ready: SSH works, Docker and Compose answer, nothing else holds the public ports, and DNS for each hostname points at the VPS. Certificates are issued automatically the first time each hostname is requested.

To publish more hostnames or add [agents](#configuration), use the Hostnames and Agents pages. A change waits in a tray until you open **Review**; **Apply** then writes the files, and home reloads them by itself within a few seconds. If the edge's files changed, the UI updates it over SSH, or lists the files to copy. The command line does the same:

```sh
docker compose run --rm ctl deploy   # shows a diff, asks, then updates the edge
```

`docker compose up -d` is needed only when `.env` changes, which `ctl` tells you when it happens; the generated files reload without it.

The web UI's port is open to everything that can reach your home server on that port, and it is not meant for the internet. Keep it to your home network and don't forward it. See the [security model](#security-model).

If `docker compose up -d` reports that the gateway is unhealthy, `docker compose logs gateway` shows what WireGuard's container saw. Most often the configuration has not been generated yet (the log says `No valid tunnel config found`; generate in the UI or run `ctl init`, then `docker compose up -d` again), or the kernel has no WireGuard support (`ip link add dev wg0 type wireguard` fails). If the log says permissions could not be set, the generated files belong to a different user than the gateway runs as, for example after running `ctl` with `sudo`; it is harmless, and `docker compose run --rm ctl apply` followed by `docker compose up -d` lines them up again.

The web UI reaches the VPS with a key of its own, made in the UI and kept in the `web-data` volume: it shows you the public half to add to the VPS's `authorized_keys`, then the VPS's host key fingerprint to trust. It never uses your agent or `~/.ssh`, unless you uncomment the `~/.ssh` line under the `hearthgate` service in `docker-compose.yml`, which gives the UI read access to your personal keys (see the security model).

On the command line, `ctl` reaches the VPS as `edge.ssh`. It signs in with your SSH agent, or with `id_ed25519`, `id_ecdsa` or `id_rsa` from `~/.ssh`. It does not read `~/.ssh/config`. If your keys live elsewhere, set `HEARTHGATE_SSH_DIR` to that directory.

If it cannot connect, `ctl` says why (no key found, key not authorised on the VPS, wrong port, changed host key, Docker missing on the VPS) and lists what to try. The [troubleshooting guide](https://hearthgate.io/docs/guides/troubleshooting/) explains each message `ctl` prints. The first time it connects it shows the VPS's host key fingerprint and remembers the key in `generated/known_hosts`.

If you have no `~/.ssh` folder yet, Docker creates an empty one owned by root when `ctl` first runs. Take it back with `sudo chown "$(id -u):$(id -g)" ~/.ssh` before you make a key in it.

### Installing the edge with your own ssh

If you leave out `edge.ssh`, or your connection needs `~/.ssh/config`, a jump host or a password, pipe the bundle through your own `ssh`:

```sh
docker compose run --rm -T ctl bundle | ssh ubuntu@203.0.113.5 \
  'mkdir -p hearthgate && cd hearthgate && tar -xzf - && { echo HEARTHGATE_PUID=$(id -u); echo HEARTHGATE_PGID=$(id -g); } > .env && docker compose up -d --remove-orphans'
```

The `.env` part records your SSH user's IDs, so the WireGuard container runs as the owner of its files.

`ctl` prints this command, filled in for your configuration, whenever the edge needs installing by hand. Repeat it whenever `ctl apply` says the edge bundle changed. The `-T` matters: without it the archive would pass through a terminal and arrive corrupted, so `ctl bundle` stops and tells you.

## Monitoring

The dashboard answers one question: can a visitor reach each hostname, and if not, which hop is broken. Everything it measures is measured at home.

- **Probes** run from home every minute by default (30 s or 5 min in **Settings → Monitoring**). Each looks up the hostname, connects to the VPS on the HTTPS port, completes a TLS handshake with the hostname and, unless you choose handshake-only, sends `HEAD /` with the User-Agent `Hearthgate-probe/<version>`. A 405 from your app counts as up. Probe requests are left out of the traffic counts.
- **The gateway** writes the tunnel's last handshake and each agent port's state to a status file every few seconds, which the UI reads. It holds no keys.
- **Request counts** come from Caddy's access log when `monitoring.traffic` is on (below).
- **The edge poll** runs only with SSH access, every 5 minutes by default: container states, CPU, memory and disk on the VPS, and checksums of the edge's files. Without SSH the Edge page shows what home can see and nothing more.
- **History** is kept in the `web-data` volume: one-minute detail for 48 hours, then hourly figures and the activity log for 90 days (30 if you choose). **Reset history** in Settings → Monitoring empties it.

`monitoring.traffic` in `hearthgate.yml` turns on request counts per hostname: the number, the status classes, the bytes and how long responses took. The wizard turns it on for a new project; without the key it is off, and then Caddy writes no log. With it on, Caddy keeps the time, the hostname, the method, the status, the response size and the duration of each request, in the `caddy-logs` volume, rolled at 10 MiB with one older file kept. It deletes the visitor's address and port, the path and query string, every request and response header and the TLS details before the line is written. Turn it off in Settings → Monitoring, or remove the key, and apply.

## Connecting your containers

Your containers join a network. They need no published ports, extra capabilities or special network modes.

| Where | Join network | Result |
|---|---|---|
| Home app you want public | `hearthgate-dmz` | The gateway proxies the hostname in `publish` to it |
| Home monitoring hub | `hearthgate-mgmt` | It reaches each agent at `gateway:<port>` |
| Edge agent | `hearthgate-agents` | It is reachable from home only |

The examples use [Immich](https://immich.app) and [Beszel](https://beszel.dev), but any HTTP app and any hub-and-agent tool work the same way. The guides [Publish a service](https://hearthgate.io/docs/guides/publish-a-service/) and [Monitor the edge](https://hearthgate.io/docs/guides/monitor-the-edge/) go through each step by step.

### Home: publish Immich

Add the network to the server container in Immich's own compose file. Its database and other containers stay private.

```yaml
services:
  immich-server:
    networks: [default, hearthgate-dmz]

networks:
  hearthgate-dmz: { external: true }
```

Uploads go through as raw TCP, so there is no request size cap on large videos.

Apps see requests arriving from the gateway (`10.210.1.2` by default) with the visitor's address in `X-Forwarded-For`. If your app has a "trusted proxies" setting, add the gateway's address there.

### Edge: run a Beszel agent

```yaml
services:
  beszel-agent:
    image: henrygd/beszel-agent
    environment:
      LISTEN: 45876
      KEY: "<public key shown by your Beszel hub>"
    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
    networks: [hearthgate-agents]

networks:
  hearthgate-agents: { external: true }
```

On a Docker network the agent reports the container's network traffic, not the host's. CPU, memory, disk and container stats are unaffected.

### Home: run the Beszel hub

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

In the hub, add a system with host `gateway` and port `45876`. Leave the agent's `HUB_URL` and `TOKEN` unset: those make the agent dial the hub, which is the direction Hearthgate blocks.

## Configuration

`hearthgate.yml` is the only file you edit, in the UI or by hand. It never leaves your home server. It lives at `generated/hearthgate.yml`; a `hearthgate.yml` beside the compose file is a link to it, and a file from an earlier release there is moved in on the next run. The [configuration reference](https://hearthgate.io/docs/reference/configuration/) has a full example and the validation rules.

| Key | Default | Description |
|---|---|---|
| `edge.address` | required | Public IP or hostname of the VPS |
| `edge.ssh` | none | `user@host` that `ctl` uses to install, control and check the edge |
| `edge.ssh_port` | `22` | SSH port |
| `edge.dir` | `hearthgate` | Directory for the bundle on the VPS, relative to the SSH user's home |
| `edge.wireguard_port` | `51820` | Public UDP port for the tunnel |
| `edge.https_port` | `443` | Public HTTPS port |
| `edge.http_port` | `80` | Public HTTP port; it only redirects to HTTPS |
| `publish` | required | Map of public hostname → `container:port` on `hearthgate-dmz` |
| `agents` | none | Map of name → `container:port` on `hearthgate-agents` |
| `tls.ca` | `letsencrypt` | `letsencrypt`, `letsencrypt-staging`, or `internal` (self-signed, for testing) |
| `tls.email` | none | Contact address given to the certificate authority |
| `monitoring.traffic` | `false` (the wizard sets `true`) | Count requests per hostname from Caddy's access log; see [Monitoring](#monitoring) |
| `tunnel.subnet` | `10.210.0.0/30` | Addresses used inside the tunnel |
| `networks.dmz` | `10.210.1.0/24` | Subnet of `hearthgate-dmz` |
| `networks.mgmt` | `10.210.2.0/24` | Subnet of `hearthgate-mgmt` |
| `networks.agents` | `10.210.3.0/24` | Subnet of `hearthgate-agents` |

On `hearthgate-dmz` and `hearthgate-mgmt`, the gateway always takes the second address (`.2`), and Docker assigns your containers addresses only from the upper half of the subnet (`10.210.1.128/25` by default). That way an app that starts before the gateway, as can happen after a reboot, cannot take the gateway's address.

Docker cannot change the subnet of a network that containers are attached to. If you change one under `networks`, `ctl apply` tells you what to stop first.

An agent's port is used unchanged on the tunnel and at `gateway:<port>`. Ports 80, 443 and 2019 are taken, and two agents can't share one, so give a different port where needed:

```yaml
agents:
  beszel: beszel-agent:45876
  exporter:
    target: node-exporter:9100
    listen: 19100          # hubs connect to gateway:19100
```

After a hand edit, run `docker compose run --rm ctl deploy`: it shows a diff, asks, then updates the edge, and home reloads its files by itself. Only a change to `.env` needs `docker compose up -d`.

## Commands

Run each as `docker compose run --rm ctl <command>`. (The image's default is the web UI, so the `ctl` service names `ctl` as its entrypoint.) The [`ctl` reference](https://hearthgate.io/docs/reference/ctl/) covers every flag, exit status and environment variable.

| Command | What it does |
|---|---|
| `init` | Generates the keys and renders both stacks from `hearthgate.yml`. With no `hearthgate.yml` it points you at the web UI's setup wizard |
| `deploy` | Checks the VPS, applies pending changes, pushes the edge, waits for the tunnel and runs `check` |
| `push` | Copies the edge bundle over SSH and starts it |
| `bundle` | Writes the edge bundle to standard output as a `tar.gz`, for installing with your own `ssh` |
| `apply` | Re-renders after a config change, previews the diff, and pushes the edge if it changed |
| `status` | Shows whether the generated files, the edge and the tunnel are in step |
| `edge up` / `down` / `restart` | Starts, stops or restarts the edge stack on the VPS |
| `edge status` | Shows whether the edge is installed, running, up to date and connected |
| `edge logs` | Shows the edge's logs; `-f` follows, `-tail N` sets the length, and `tunnel` or `proxy` picks one service |
| `check` | Tests DNS, the certificates, the tunnel handshake, and that home ports other than 443 are closed to the edge |
| `rotate` | Replaces the WireGuard keys on both sides |
| `version` | Prints the Hearthgate version |

`deploy` is `apply`, `push` and `check` in one, with a check of the VPS in front; the separate commands remain for doing one step at a time. `deploy`, `apply` and `rotate` take `-yes` to skip the prompt. `apply` and `rotate` take `-no-push` to leave the edge to you, and `deploy -wait N` sets how many seconds to wait for the tunnel (60 by default).

Each command ends by listing the commands to run next. Output is coloured on a terminal; set `NO_COLOR=1` to turn that off.

## Starting and stopping

Each side is started and stopped from your home server:

| | Home gateway | Edge (on the VPS) |
|---|---|---|
| Start | `docker compose up -d` | `docker compose run --rm ctl edge up`, or the Edge page |
| Stop | `docker compose down` | `docker compose run --rm ctl edge down`, or the Edge page |
| Is it working? | The dashboard, or `docker compose ps` | The Edge page, or `docker compose run --rm ctl status` |

`edge down` asks first, because every published hostname goes offline. It stops the containers and deletes nothing, and the edge stays stopped across VPS reboots until `edge up`. These commands need `edge.ssh`; without it, run `docker compose` in the bundle directory on the VPS.

`status` is the quick look: it compares the files on the edge with the ones generated at home, and reads the tunnel's last handshake. `check` does the same and also tests each certificate and probes the home firewall from the edge.

## Upgrading

Releases are published as `ghcr.io/xrvo/hearthgate:<version>` for `amd64` and `arm64`, and each release's `docker-compose.yml` names that version. To upgrade, replace the whole compose file, not only the version line: the `ctl` service depends on its `entrypoint: [ctl]` now that the image runs the web UI by default, and the gateway's watcher and the web UI's mounts come from the file too. Then re-apply:

```sh
wget -O docker-compose.yml https://github.com/xrvo/hearthgate/releases/latest/download/docker-compose.yml
docker compose up -d
docker compose run --rm ctl apply   # shows what the new release changes, then updates the edge
```

With SSH access, the UI offers to update the edge after the home upgrade; without it, copy the edge files it lists. Your password, certificate and history survive the upgrade in the `web-data` volume.

Between releases, rebuilds of the WireGuard, Caddy and nginx images (bug and security fixes) arrive when you pull. At home:

```sh
docker compose pull && docker compose up -d
```

On the edge, run the same two commands in the edge directory on the VPS (`~/hearthgate` unless you set `edge.dir`).

If `ctl apply` says a release changes the addresses of `hearthgate-dmz` or `hearthgate-mgmt`, follow the steps it prints before `docker compose up -d`. Docker has to recreate those networks, so the apps and hubs attached to them must be stopped first.

[Updates and maintenance](https://hearthgate.io/docs/guides/maintenance/) also covers rotating keys, backing up, moving to a different VPS and removing Hearthgate.

## How it works

Each side runs a tunnel container, holding the WireGuard interface and the firewall, with proxies sharing its network namespace. At home a web UI container, on a network of its own, sets it all up.

- **Edge:** an nginx `stream` proxy passes public 443 to the home gateway with PROXY protocol, so home sees real client IPs. It also exposes each agent on the tunnel address only.
- **Home:** Caddy terminates TLS and routes by hostname. A second nginx `stream` proxy carries hub-to-agent connections.
- **Certificates:** Caddy uses the TLS-ALPN-01 challenge, which works through the passthrough.
- **Firewall:** generated, default-deny, input rules only. IP forwarding is disabled in both tunnel namespaces, and neither side uses NAT.
- **Keys:** both WireGuard key pairs are generated at home. The edge's key reaches it inside the pushed bundle.
- **Separation:** every container gets a directory holding only its own files, mounted read-only. Only the tunnel container has the WireGuard keys and the `NET_ADMIN` capability. Caddy and nginx share its network, but can neither read the keys nor change the firewall, and the firewall is loaded before the tunnel interface comes up. At home, the files under `generated/home/tunnel/` are data only: a watcher in the gateway container checks them against a whitelist, refuses the whole update if anything else is in them, then loads the firewall and brings the tunnel up or reloads it with `ip` and `wg`. It runs nothing from them, and it reloads by itself when they change.
- **Images:** the stacks run ready-made images only. The tunnel runs [linuxserver/wireguard](https://github.com/linuxserver/docker-wireguard), whose own start-up brings up the edge's generated `wg0.conf` with `wg-quick` and loads the firewall in its `PreUp` hook. At home the gateway runs Hearthgate's watcher instead (see Separation) on the same image; the tunnel itself is the kernel's built-in WireGuard on both sides. Caddy and nginx run from their official images. Each is pinned by version tag, never by digest: the current wireguard-tools release, Caddy's current minor release and nginx's stable branch, so rebuilds with bug and security fixes arrive without breaking changes. [`docker-compose.yml`](docker-compose.yml) names them, and `ctl` gives the edge the same WireGuard and nginx images.
- **Own code:** two Go programs in one image, `ghcr.io/xrvo/hearthgate`, which this repository builds on Alpine and publishes with a build provenance attestation. `ctl` runs one-shot and never listens on the network. `web`, the image's default, is the web UI: it listens on your home network (port 8484), as the `hearthgate` service.

Everything `ctl` and the UI write is in `generated/`, plus `.env`, which only `ctl` writes. Keep `generated/state.json` private and backed up: it holds the tunnel keys. That file and `generated/hearthgate.yml` are enough to rebuild everything else: put them beside `docker-compose.yml` on a new home server and run `ctl apply`. The UI's own state (password hash, certificate, SSH key, history) is in the `web-data` volume and is not needed for that.

## Security model

**If the edge is compromised, the attacker can:**

- Take your services offline or drop connections
- See connection metadata: client IPs, timing and volume
- Forge the client IP that home logs
- Send traffic to the gateway's port 443, the same as anyone on the internet
- Feed false data to your monitoring hubs through the agents

**The attacker cannot:**

- Read or modify traffic contents (TLS ends at home)
- Obtain your TLS keys or your config
- Reach any other port, container or host on your home network
- Change what is published or reachable

**What you are trusting:** the images the stacks run, and their publishers: linuxserver.io for `linuxserver/wireguard`, and the official Caddy and nginx images; your kernel's WireGuard; and the Hearthgate image, which runs `ctl` and the web UI at home and holds your SSH access to the edge. You can check that a Hearthgate image was built by this repository's release workflow from its source:

```sh
gh attestation verify oci://ghcr.io/xrvo/hearthgate:0.1.1 --owner xrvo
```

### The web UI

The UI is a second thing to trust at home. Sign-in is one password, chosen with a one-time code that only someone who can read the server's logs gets. Sessions last an hour idle and twelve hours at most, wrong passwords back off, every change needs a CSRF token and a same-origin request, and the page allows no inline script. The UI's certificate is its own, self-signed and fingerprinted in the log; HSTS is sent only if you put your own certificate in `web-data`, because a browser that remembered HSTS for a self-signed one could not get past its renewal.

If the UI is compromised, the attacker gets what `generated/state.json` holds, both WireGuard keys, and control of what is published, as anyone who can write your config would. The gateway's watcher applies what the UI writes within seconds, but only after checking it against a whitelist of settings: it runs nothing from those files and refuses an update with anything else in it. The UI can't change the compose file or `.env`: the project is mounted read-only, and only `generated/` is writable, with the directories other containers mount pinned so the UI can't swap them for links. So it can't choose the images, capabilities or mounts of the gateway or `ctl`.

- **With SSH on,** it also controls the VPS through its own key in `web-data`. The VPS is already untrusted, so that adds little, unless you uncommented the `~/.ssh` line in `docker-compose.yml`: then your personal keys are readable too. Leave it commented unless you need it.
- **Without SSH,** it holds no credential for the VPS.
- **On the manual path** the browser shows the edge's private key and preshared key, hidden until you ask, served only to a signed-in session and not cached. The home private key is never shown.
- **The VPS is hostile to the UI too.** Edge logs, check results and `ssh` errors are shown as escaped text, stripped of control codes, cut to a length and never acted on.
- **Its port is on the LAN.** Don't forward it. The UI's network is separate from `hearthgate-dmz`, but Docker publishes its port on the host, which apps on `hearthgate-dmz` can also reach through the host's address. The gateway logs a warning if it sees that; block it with `iptables -I DOCKER-USER -s <dmz subnet> -p tcp -m conntrack --ctorigdstport 8484 --ctdir ORIGINAL -j DROP` (adjust the port if you changed it).
- **To go without the UI,** stop it with `docker compose stop hearthgate`, or remove the service from `docker-compose.yml`. `ctl` does everything it does.
- **Let's Encrypt publishes your hostnames.** Every certificate goes into public Certificate Transparency logs, so anyone can see which hostnames you publish. Self-signed (`internal`) publishes nothing but every browser warns until you install Caddy's root certificate, and many phone apps refuse it. Staging has the same trust problem as self-signed, with looser rate limits for testing.
- **The traffic statistics keep counts, not visitors.** See [Monitoring](#monitoring): the access log drops addresses, paths and headers before writing, and is empty with `monitoring.traffic` off.

**Out of scope:** vulnerabilities in the apps you publish. Hearthgate keeps them on an isolated network but does not add authentication in front of them.

Report security issues privately; see [SECURITY.md](SECURITY.md).

## Limitations

- **IPv4 inside the stacks.** Visitors arriving at the VPS over IPv6 are served, but home sees the VPS's Docker address in place of theirs.
- **The tunnel endpoint is resolved once,** when the gateway starts. If `edge.address` is a hostname that can't be resolved then, the gateway restarts itself until it can. If the address behind the name changes later, restart the gateway.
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
That needs Docker socket access near the gateway, which is the one container the edge can talk to. A static file keeps the socket away from it.

**Can I use my existing reverse proxy?**
Not at the gateway. You can put it behind the gateway as a `publish` target.

**Can I add login or SSO in front of an app?**
Run your auth proxy at home on `hearthgate-dmz` and publish that instead of the app.

**Can I try it before pointing DNS at the VPS?**
Set `tls.ca: internal` to get self-signed certificates, or `letsencrypt-staging` to rehearse issuance without using up rate limits.

**Do I need a DNS API token?**
No. Certificates use the TLS-ALPN-01 challenge, which works through the passthrough. The only DNS you need is a record for each hostname, pointing at the VPS.

**Can I use Cloudflare's proxy (the orange cloud) in front?**
No. A proxying CDN ends TLS itself, which is what Hearthgate avoids, and the certificate challenge would not reach home. Set the records to DNS only.

More in the [FAQ](https://hearthgate.io/docs/faq/) on the website.

## Roadmap

- [ ] Raw TCP and UDP publishing
- [ ] Wildcard certificates through DNS-01
- [ ] Real visitor addresses for IPv6 clients
- [ ] Multiple edges
- [ ] Optional CrowdSec at the gateway

## Development

```sh
go test ./...           # unit tests
bash tests/e2e/run.sh   # both stacks on one Docker host; needs WireGuard in the kernel
```

The end-to-end test checks the paths that must work and, more importantly, the ones that must not. See [CONTRIBUTING.md](CONTRIBUTING.md).

To run a stack with your own build, give the image the name `docker-compose.yml` uses, so Compose finds it locally and does not pull the release:

```sh
docker build -t "$(sed -n 's/^x-image: &image //p' docker-compose.yml)" .
```

## License

[AGPL-3.0-or-later](LICENSE)

Hearthgate is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the [GNU Affero General Public License](LICENSE) for more details.
