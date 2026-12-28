<p align="center"><img src="docs/logo.svg" width="96" height="96" alt=""></p>

<h1 align="center">Hearthgate</h1>

<p align="center"><strong>A self-hosted tunnel for people who don't trust their VPS.</strong></p>

<p align="center">
  <a href="https://hearthgate.io">Website</a> ·
  <a href="https://hearthgate.io/docs/quick-start/">Quick start</a> ·
  <a href="https://hearthgate.io/docs/">Docs</a> ·
  <a href="https://hearthgate.io/docs/concepts/security-model/">Security model</a>
</p>

> **Early release.** Releases may change the compose file and stored data with no upgrade path: pin a version tag. The code is written with AI and has had no independent audit: see [How this started, and how it uses AI](#how-this-started-and-how-it-uses-ai).

Tools like Pangolin, Cloudflare Tunnel and most reverse-proxy-on-a-VPS setups share one design choice: TLS ends on the cloud server, and the cloud server decides what it can reach inside your network. Whoever controls that server (a provider, an attacker, a bad image update) can read your logins and reconfigure its way further in.

Hearthgate turns that around. The VPS is a dumb pipe that forwards encrypted traffic. Your home server holds the TLS keys, the firewall policy and the settings.

A VPS is on the public internet all day, and with AI, finding a flaw and using it takes less and less time. Hearthgate doesn't assume that yours will hold. It is built so that a break-in there gets as little as possible.

| If the VPS is compromised… | Typical VPS tunnel | Hearthgate |
|---|---|---|
| Can it read your traffic and passwords? | Yes | Not in passing: it relays ciphertext. An attacker could request a certificate of their own; [one DNS record](#lock-certificates-to-home) stops that |
| Does it hold your TLS keys? | Yes | No |
| Can it change what's exposed? | Yes | No, the settings live at home |
| What can it reach at home? | Whatever it's configured to | Two ports: Caddy's 443 and 80 |

![Visitors connect to the low-trust VPS on ports 443 and 80. Edge nginx passes the TCP stream, still encrypted, to edge WireGuard, which forwards it through the tunnel that home dialled. Home WireGuard forwards it to Caddy, which terminates TLS and routes to your apps on hearthgate-dmz. Monitoring hubs on hearthgate-mgmt reach agents on the VPS through the gateway. Hearthgate, the web UI on hearthgate-lan and hearthgate-mgmt, writes the WireGuard and Caddy configs, probes the path and, if SSH is on, installs and updates the edge.](docs/architecture.svg)

![The Dashboard: every hostname is reachable, with the path from visitors through the VPS and the WireGuard tunnel to Caddy and each app at home.](docs/dashboard.png)

For the details, see [How it works](https://hearthgate.io/docs/concepts/how-it-works/).

## What you get

- **Public HTTPS for home services** with automatic certificates and no DNS API token.
- **No inbound ports at home.** Home dials out, so it works behind CGNAT.
- **Managed from a web UI at home.** Setup, publishing, agents, the edge, backups, and a dashboard that checks each hostname from home. No config file to edit by hand.
- **Stock images.** Both sides run `linuxserver/wireguard` and the official Caddy and nginx images. The only Hearthgate image is the web UI, which writes their configs.
- **Safe-direction monitoring.** Home pulls from agents running on the VPS; the VPS never pushes into home.
- **Plain Docker Compose.** Your containers join a network and need no special modes or capabilities.

## Requirements

- **Home:** Linux with kernel 5.6+ (built-in WireGuard) and Docker 25 or later with Compose 2.29 or later (`docker version`, `docker compose version`).
- **VPS:** a public IP, kernel 5.6+, Docker with Compose 2.17+, and `443/tcp`, `80/tcp` and `51820/udp` open in its firewall and at the provider.
- **DNS:** a record for each hostname you publish, pointing at the VPS.
- **Optional:** an SSH user on the VPS that can run `docker`, so the UI installs and updates the edge for you.

**Tested** end to end on a Linux Docker engine 29.10.1 (iptables and nftables backends, including a daemon restart) on Docker Desktop 4.102 for Mac on Apple Silicon, and on Docker Desktop 4.101 for Windows 10 (WSL 2); the home stack also on Docker 25.0 with Compose 2.29. Also tested on a real home server and VPS: rootless Docker, a VPS provider's port publishing, and a host reboot. Reports are welcome.

## Quick start

On your **home server**, in a directory of its own:

```sh
wget https://github.com/xrvo/hearthgate/releases/latest/download/docker-compose.yml
docker compose up -d
docker compose logs hearthgate       # the certificate fingerprint and a one-time setup code
```

1. Open `https://<your home server>:8484`. The browser warns once about the UI's self-signed certificate: check that the fingerprint it shows matches the log, then continue. Keep this port on your home network and don't forward it.
2. Enter the setup code and choose a password.
3. Run the setup wizard. It asks for the VPS's address, the first hostname and the container it reaches, and the certificate authority, then makes the WireGuard keys and writes home's files. Its first step can restore a backup instead. Home's WireGuard picks up its new `wg0.conf` by itself within a few seconds.
4. Install the edge on the VPS (see [Installing the edge](#installing-the-edge)). The wizard moves on once the edge answers.
5. Add the DNS record that [locks certificates to home](#lock-certificates-to-home). Until you do, whoever takes over the VPS can get a certificate of their own and read that hostname's traffic. The hostname's page shows the exact record, and whether DNS has it.

## Installing the edge

**Over SSH (recommended).** Make a user for Hearthgate in the `docker` group:

```sh
sudo useradd -m -s /bin/sh -G docker hearthgate
```

Give the wizard (or the Edge page) that user and the VPS's address, and add the public key it shows to the user's `authorized_keys`. **Verify SSH** (**Test connection** on the Edge page) pins the host key the VPS presents the first time and shows its fingerprint; if that key later changes, every SSH action stops until you compare the new one (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the VPS) and trust it. Hearthgate then installs the edge, and from then on updates it, starts and stops it, and shows its logs and checks. A user in the `docker` group is root on the VPS in all but name, and so is this key.

**By hand.** Choose **Copy the files by hand instead** in the wizard, download `hearthgate-edge.tar.gz`, copy it to the VPS and run:

```sh
mkdir -p ~/hearthgate && chmod 700 ~/hearthgate && tar -xpzf hearthgate-edge.tar.gz -C ~/hearthgate
cd ~/hearthgate && docker compose up -d --remove-orphans
```

The archive holds the edge's private key: delete it once unpacked. Hearthgate then never connects to the VPS; after a change that touches the edge, it lists the files to copy and the commands to run. See [Install the edge by hand](https://hearthgate.io/docs/guides/manual-edge/).

One edge works with one Hearthgate at a time, because each has its own keys. If you point a second one (a test install, say) at the same VPS with SSH access, its Edge page and Dashboard say that another Hearthgate has the edge and offer **Take over the edge**. The other one's hostnames are offline until it takes the edge back the same way.

## Publishing an app

Add the network to the app's container in its own compose file. Its database and other containers stay private.

```yaml
services:
  immich-server:
    networks: [default, hearthgate-dmz]
    cap_drop: [NET_RAW]    # keeps this app from posing as another container on the network

networks:
  hearthgate-dmz: { external: true }
```

Then add the hostname on the **Hostnames** page, with the container's name and port (`immich-server:2283`). Changes wait until you apply them: the control in the top bar counts them and opens the **Changes** panel, which lists them with an undo for each and the files they write; **Apply** writes them. Publishing needs no restart and no change on the VPS.

Apps see requests arriving from Caddy, `10.210.1.3`, with the visitor's address in `X-Forwarded-For`. If your app has a "trusted proxies" setting, add that address. Don't let an app skip its login for "local" addresses: the visitor's address comes from the VPS, and visitors over IPv6 can appear with a private one.

Apps on `hearthgate-dmz` can reach each other directly. Keep an app you don't trust off it, or run it on a separate machine.

## Monitoring agents

Monitoring hubs at home, such as [Beszel](https://beszel.dev), can reach agents on the VPS through the tunnel: home pulls, and the VPS never pushes. Run the agent on the VPS on the `hearthgate-edge` network, add it on the **Agents** page with a port for hubs between 45800 and 45898, and point the hub, on `hearthgate-mgmt`, at `gateway:<port>`. Every container on `hearthgate-mgmt` can reach every agent, so join only hubs to it. Agents that dial their hub (Beszel's `HUB_URL`) won't work: that's the direction Hearthgate blocks. See [Monitor the edge](https://hearthgate.io/docs/guides/monitor-the-edge/) for a full example.

## Opening the UI through your reverse proxy

Optional. If you already run Traefik, Caddy or nginx at home, it can serve the UI under a name and certificate of its own, such as `https://hearthgate.home.example`. This is for the UI only; the apps you publish still go through Hearthgate's own Caddy.

`HEARTHGATE_HTTP_PORT` makes the UI answer over plain HTTP too, for the proxy. Give Hearthgate a network it shares with the proxy, in a `docker-compose.override.yml` next to `docker-compose.yml`, so upgrades leave it alone. Here that network is called `proxy` and already exists:

```yaml
services:
  hearthgate:
    environment:
      HEARTHGATE_HTTP_PORT: 8485
    networks:
      proxy: {}

networks:
  proxy:
    external: true
```

Then run `docker compose up -d` and set up the proxy.

**Traefik.** Add labels under `hearthgate:` in the same file, with your own hostname, entry point and, if you use one, `tls.certresolver`:

```yaml
    labels:
      - traefik.enable=true
      - traefik.docker.network=proxy
      - traefik.http.routers.hearthgate.rule=Host(`hearthgate.home.example`)
      - traefik.http.routers.hearthgate.entrypoints=websecure
      - traefik.http.routers.hearthgate.tls=true
      - traefik.http.services.hearthgate.loadbalancer.server.port=8485
```

**Caddy** (your own, not Hearthgate's):

```
hearthgate.home.example {
	reverse_proxy hearthgate:8485
}
```

**nginx.** In the `server` block that has your certificate:

```nginx
location / {
    proxy_pass http://hearthgate:8485;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
}
```

nginx looks `hearthgate` up when it starts: reload it after Hearthgate is upgraded or recreated.

Any other proxy works if it serves the UI over HTTPS and passes on the `Host` header the browser sent.

**Know what you accept:**

- **Never make this name reachable from the internet,** and don't add `8485` to `ports:`. Whoever signs in controls your tunnel.
- **Everyone who comes through the proxy counts as one client,** because Hearthgate doesn't trust the address a proxy reports. Wrong passwords by one person can keep a new browser waiting; one that has signed in before isn't affected. A session works for anyone who has its cookie and comes through the proxy.
- **Containers on the shared network can open the sign-in page,** and between the proxy and Hearthgate the traffic, your password included, isn't encrypted. Keep apps you don't trust off that network.

`https://<home server>:8484` keeps working beside it, so you can still get in when the proxy is down.

## Status and troubleshooting

The **Dashboard** shows, measured from home, whether a visitor can reach each hostname and, if not, which hop is broken: the tunnel, the edge's files, each agent, or the hostname itself. When something fails it says what to do. See [Troubleshooting](https://hearthgate.io/docs/guides/troubleshooting/) for each message.

It also keeps a history of outages and of the tunnel's uptime, and with SSH access it draws the data that goes through the tunnel and the VPS's memory, disk and load. If your provider includes a monthly amount of traffic, enter it under **Settings → Monitoring** to see how much is used. These are totals that the VPS counts, and a taken-over VPS could report wrong ones.

Times and days are shown in your browser's time zone, or in UTC without JavaScript. The monthly allowance starts over at midnight UTC.

**Settings → Monitoring** can also count requests: how many each hostname gets, how many fail and with which status, how long the answers take and how much goes each way. It is off until you turn it on. Caddy at home then writes a line for each request with the time, the hostname, the status, the sizes, the duration, and a mark if the page is one that scanners ask every site for, such as `/.env`. Hearthgate counts the lines. The visitor's address, the page and the headers are left out before a line is written, and at most 20 MB of lines are kept. On or off, Caddy's own log (`docker compose logs caddy`) names the address and the page of a request whose app didn't answer.

While requests are counted, the Dashboard also says when a hostname refuses far more requests in an hour than usual (401, 403 or 429: somebody may be guessing passwords), or is asked for far more pages that don't exist (404: probably a scanner). "Usual" comes from the last seven days, and it takes half a day of counting to have one. This is a hint, not protection: it blocks nothing, can't say who it was, and misses slow attempts and apps that answer a wrong password with 200. Use two-factor sign-in in your apps and keep them up to date.

Home's WireGuard applies every new `wg0.conf` by itself within a few seconds: after the wizard, a restore, Apply, or a change of the VPS's address. Its log shows each change it applies (`docker compose logs wireguard`).

For a bug report, **Settings → Support bundle** downloads a `.tar.gz` with every secret redacted. It still holds your hostnames, the VPS's address and recent activity: read it before you share it.

## Backup and upgrading

**Settings → Backup** downloads the settings, both tunnel keys, the SSH key and the VPS's pinned host key in one file, encrypted with a passphrase. It leaves out the UI's password and certificate, and Caddy's certificates and ACME account: a new machine gets a new account, so [update the CAA record](#lock-certificates-to-home) if you have one. Restore it in the wizard's first step or in Settings; because the keys are the same, the edge keeps working without a reinstall. Before it writes anything, it shows the backup's date and hostnames and what it replaces here, and asks: check that it is the backup you meant, not an older one.

To upgrade, change the tag on the `hearthgate` service's `image:` line in `docker-compose.yml` (or download the release's compose file in its place), then:

```sh
docker compose pull
docker compose up -d
```

Running the same two commands at home and in the edge directory on the VPS also brings the pinned WireGuard, Caddy and nginx images' fixes. If a release changes any home or edge file, the control in the top bar shows it, ready to apply. **Settings → Update check**, off by default, asks GitHub once a day, and at each start, whether a newer release is out.

## Security model

**If the VPS is compromised, the attacker can:**

- Take your services offline or drop connections
- See connection metadata: client IPs, timing and volume
- Forge the client IP that home logs
- Send traffic to Caddy's ports 443 and 80, the same as anyone on the internet
- Get a certificate of their own for your hostnames, because DNS points at the VPS, and use it to read and change traffic, unless you [lock certificates to home](#lock-certificates-to-home)
- Change anything visitors request over plain HTTP, before the redirect to HTTPS
- See the names, targets and ports of your monitoring agents
- Feed false data to your monitoring hubs through the agents

**The attacker cannot:**

- Read or modify HTTPS traffic without such a certificate (TLS ends at home)
- Obtain your TLS keys, or any other settings
- Reach any other port, container or host on your home network
- Change what is published or reachable

**Hearthgate protects you from the VPS, not from the apps you publish.** A published app is open to the whole internet, and Hearthgate puts no login in front of it. Someone who breaks into the app is in its container at home. From there they reach the other apps on `hearthgate-dmz` and, as from any container on a normal Docker network, usually your LAN too. So publish only what has to be public, keep it up to date, put an auth proxy in front where you can ([FAQ](#faq)), and run what you don't trust on a separate machine or VLAN. For things only you use, a private VPN such as WireGuard or Tailscale is the better choice.

**Hearthgate is the most trusted thing at home.** It writes the `wg0.conf` that home WireGuard runs as root, and holds both tunnel keys and, with SSH on, the key to the VPS. Guard the UI's password, keep its port on your LAN, and treat the `hearthgate` and `wireguard` volumes and backups like the keys they hold. Open the UI by a hostname or address that no other HTTPS service uses: a browser sends its session cookie to every port on the same host. Every value from the settings passes a strict grammar before it reaches a rendered file or a command run over SSH.

The full model, covering what each container may do, the firewalls, the web UI and how to verify the image, is at [Security model](https://hearthgate.io/docs/concepts/security-model/). Report security issues privately; see [SECURITY.md](SECURITY.md).

### Lock certificates to home

Recommended. A certificate authority gives a certificate to whoever answers at the address in DNS, and that is the VPS. A CAA record that names home's Let's Encrypt account makes authorities refuse everyone else.

Each hostname's page in the UI shows the exact record to add under **Who can get its certificate**, and whether DNS has it, lacks it or names another account. **Hostnames** lists which ones are locked to home, and the Dashboard says when some aren't, or when a record will have home's renewal refused:

```
app.example.com.  CAA  0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1234567890"
```

The UI reads the account's address from Caddy's log at the next certificate or renewal. To have it sooner, or to add the record without the UI, read it at home and paste it on that page:

```sh
docker compose exec caddy sh -c 'grep -ho "https://[^\"]*/acct/[0-9]*" "$(ls -t /data/caddy/acme/acme-v02*/users/*/*.json | head -1)"'
```

A new record can take a while to show: your DNS server at home may repeat its last answer for up to half an hour, sometimes longer. Hearthgate looks again every 10 to 30 minutes until a hostname is locked, and **Check DNS again** on those pages asks at once.

**If your DNS is at Cloudflare,** it adds [CAA records of its own](https://developers.cloudflare.com/ssl/edge-certificates/caa-records/) to a domain that has one while Universal SSL is on, and its dashboard doesn't show them. They let any Let's Encrypt account get certificates, so the hostname stays "not locked". If Cloudflare proxies none of the domain's names, turn Universal SSL off under **SSL/TLS → Edge Certificates**.

A hostname that is a CNAME can't have a record of its own. Put it on the parent domain, where it applies to every name below that has none, so check that nothing else there needs another authority or account.

**Update the record if the account changes, or renewals fail.** That happens when the `caddy-data` volume is lost or left behind in a move to another machine, and at the next renewal after you set another contact email. Caddy's log names the new account even when the CAA record refuses it, so the page then shows the new record. The record doesn't revoke certificates already issued. DNS answers aren't authenticated, so take what the page says as a check, not as proof. Keep the DNS account itself out of the VPS's reach.

### Keep apps away from the UI

Optional hardening. Any container on the Docker host, whichever network it is on, can reach the UI's published port; the password, the sign-in backoff and CSRF checks protect it. For more, have the host drop what comes to that port from anywhere but your LAN and the host itself.

First find the host's LAN interface: the name after `dev` in the output of `ip route show default`. Put it in place of `eth0` below. A wrong name keeps your LAN away from the UI until you remove the rules; they touch no other port, so SSH to the host, your apps and the tunnel go on. If you publish the UI on a host port other than 8484, put that port in too.

Then run one of these as root. Use `nft` if the host has it:

```sh
nft add table inet hearthgate
nft add chain inet hearthgate ui '{ type filter hook prerouting priority mangle; policy accept; }'
nft add rule inet hearthgate ui iifname != '{ "lo", "eth0" }' fib daddr type local tcp dport 8484 drop
```

If you also open the UI over a VPN or a second network card, add its interface inside the last braces: `{ "lo", "eth0", "tailscale0" }`. Without `nft`, use `iptables`, which takes one interface:

```sh
iptables -t mangle -I PREROUTING ! -i eth0 -p tcp --dport 8484 -m addrtype --dst-type LOCAL ! --src-type LOCAL -m comment --comment hearthgate-ui -j DROP
ip6tables -t mangle -I PREROUTING ! -i eth0 -p tcp --dport 8484 -m addrtype --dst-type LOCAL ! --src-type LOCAL -m comment --comment hearthgate-ui -j DROP
```

Both cover IPv4 and IPv6, either of Docker's firewall backends, and Docker before 28. Your own containers that open the UI's published port are kept out too; a [reverse proxy on a shared network](#opening-the-ui-through-your-reverse-proxy) isn't affected.

**To remove them,** run `nft delete table inet hearthgate`, or the two `iptables` commands with `-D` in place of `-I`. Running the commands twice adds a second copy, which does no harm; with `iptables`, remove it as many times as you added it.

**They are gone after a reboot.** To load them at each start, put the commands you ran in `/usr/local/sbin/hearthgate-ui-rules` under a first line `#!/bin/sh`, make it executable with `chmod 755`, save this as `/etc/systemd/system/hearthgate-ui-rules.service`, and run `systemctl enable hearthgate-ui-rules`:

```ini
[Unit]
Description=Keep containers away from Hearthgate's UI
After=nftables.service firewalld.service
Before=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/hearthgate-ui-rules

[Install]
WantedBy=multi-user.target
```

- **ufw** leaves these rules alone. Its own rules don't filter the ports Docker publishes, so they can't replace these.
- **firewalld** can clear the `iptables` rules when it starts; use the `nft` ones.
- **`nftables.service`**, if you restart it, usually clears every table first, Docker's too: run the commands again.

They don't cover containers on the host's own network (`network_mode: host`), which count as the host, or on a macvlan or ipvlan network, which count as devices on your LAN. Nor do they cover rootless Docker, where containers connect as a program on the host, or Docker Desktop, which has no host firewall for this. There, don't run apps you don't trust.

## Limitations

- **HTTP services only.** Raw TCP and UDP publishing are planned.
- **No wildcard certificates.** Each hostname gets its own; wildcards through DNS-01 are planned.
- **IPv4 inside the stacks.** Visitors arriving over IPv6 are served, but home sees the VPS's Docker address in place of theirs; real addresses are planned.
- **One edge.** A deployment has a single VPS; multiple edges are planned.
- **The VPS address is set once,** in the wizard. A hostname can move to a new VPS through DNS (home's WireGuard follows by itself); an IP address can't, so use a hostname if you might move.
- **"Applied" means written for Caddy.** Caddy has no admin API here, so a config it refused shows up as failing hostname probes.

Also planned: optional CrowdSec in front of Caddy, and pushing changes to home's WireGuard over an API, in place of the stopgap watcher in `docker-compose.yml` that polls `wg0.conf` and restarts the container.

## Alternatives

Hearthgate is deliberately small. The web UI is for you, the owner, with one password: there are no visitor accounts, no login or SSO in front of your apps and no user management. If you want those and trust your VPS, Pangolin is a good choice.

| | TLS ends at | Policy lives at | Good fit when |
|---|---|---|---|
| **Hearthgate** | Home | Home | You want a public endpoint and don't trust the VPS |
| Pangolin | VPS | VPS | You want visitor-facing auth and user management, and trust the VPS |
| Cloudflare Tunnel | Cloudflare | Cloudflare | You're fine with a third party seeing traffic |
| Tailscale / Headscale / NetBird | n/a | Control plane | You need private access between many devices |
| frp / rathole | Your choice | Split | You want to hand-wire individual ports |

## How this started, and how it uses AI

I didn't want to hand a VPS the keys to my home server. So more than two years ago I built a tunnel by hand: a WireGuard server and nginx on the VPS, and at home a WireGuard client that set up its firewall rules before it connected. I have used it since. Hearthgate makes that idea something others can set up, with a web UI in place of hand-written configs.

**The hand-built tunnel was my work. The code in this repository is written by AI,** since November 2026. That is not only the web UI: it includes what writes the WireGuard, firewall, Caddy and nginx configs, the SSH connection to the VPS and the backups.

- **What I do:** I decide what gets built. I review the architecture, above all what touches WireGuard and Caddy, and the compose files, and I test the UI by using it. I don't review the code line by line.
- **What checks the code:** unit tests, including hostile input for the values that reach a config or a command, and an end-to-end suite that runs both sides and checks that what must be refused is refused. Both run in [CI](.github/workflows/ci.yml).
- **What hasn't happened:** no independent person has audited it. The security reviews so far were done with AI too.

If that isn't enough for you, that's a fair call. The compose files and the generated configs are short and readable: start there. Reviews are very welcome, and [SECURITY.md](SECURITY.md) says how to report what you find.

## FAQ

**I forgot the password.**
Run this on the home server; it prints a new setup code:

```sh
docker compose exec hearthgate hearthgate reset-password
```

**Does it work behind CGNAT or with a dynamic home IP?**
Yes. Home initiates the tunnel, so its address doesn't matter. If you restrict `51820/udp` on the VPS firewall to your home IP, you'll need to update that rule when the IP changes.

**Why not discover services from Docker labels?**
That needs the Docker socket, which would let whoever controls Hearthgate start any container as root. Hostnames are added in the UI instead.

**Can I use my existing reverse proxy?**
For the UI, yes: see [Opening the UI through your reverse proxy](#opening-the-ui-through-your-reverse-proxy). For the apps you publish, not in Caddy's place, but you can put it behind Caddy as a published target.

**Can I add login or SSO in front of an app?**
Run your auth proxy at home on `hearthgate-dmz` and publish that instead of the app.

**Can I try it before pointing DNS at the VPS?**
Choose **Self-signed** (Caddy's internal CA, `internal`), or **Let's Encrypt (practice)** (Let's Encrypt's staging service) to rehearse issuance without using up rate limits. Note that Let's Encrypt certificates publish your hostnames in public Certificate Transparency logs.

**Can I use Cloudflare's proxy (the orange cloud) in front?**
No. A proxying CDN ends TLS itself, which is what Hearthgate avoids, and the certificate challenge would not reach home. Set the records to DNS only.

More in the [FAQ](https://hearthgate.io/docs/faq/) on the website.

## Development

```sh
go test ./...           # unit tests
bash tests/e2e/run.sh   # both stacks on one Docker host, set up through the UI; needs WireGuard in the kernel
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the layout, the rules for changes and running the home stack with your own build.

## License

[AGPL-3.0-or-later](LICENSE)
