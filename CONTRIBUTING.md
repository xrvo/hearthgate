# Contributing

Issues and pull requests are welcome. For anything that affects the trust boundary between the VPS and home, please read [SECURITY.md](SECURITY.md) first, and report suspected vulnerabilities privately.

## Layout

| Path | What it is |
|---|---|
| `cmd/web` | `hearthgate`, the one program: the web UI (an HTTPS server with its templates, one JavaScript file and one stylesheet), `hearthgate health` and `hearthgate reset-password` |
| `cmd/web/view` | The live-update contract between pages, the server and SSE: views, regions and session-end notices |
| `internal/config` | The settings (`hearthgate.yml`), the fixed networks, addresses and ports, and the grammar every value passes |
| `internal/render` | Turns settings and keys into home's `wg0.conf`, its rules and `caddy.json`, and the edge's four files; templates in `templates/`, goldens in `testdata/` |
| `internal/diff` | Small line diff with WireGuard secret redaction for previewing config changes |
| `internal/project` | Prepare, Compare and ApplyPlan, the volumes Hearthgate writes, resolving the VPS address, and the edge over SSH (preflight, send, checks) |
| `internal/remote` | The SSH client, on `golang.org/x/crypto/ssh`, with pinned host keys |
| `internal/monitor` | What the UI measures: the tunnel and agent probes, hostname probes, the edge poll, the address watch, the store and the events |
| `internal/web/chart` | Server-rendered SVG charts for the UI, with golden tests in `testdata/` |
| `internal/backup` | The encrypted backup file |
| `internal/keys`, `internal/state` | WireGuard key generation and the saved key file |
| `Dockerfile` | The Hearthgate image: one static binary and CA certificates, `FROM scratch` |
| `docker-compose.yml` | The home stack: `wireguard`, `caddy` and `hearthgate`; users download it from the release |
| `.github/workflows/ci.yml` | Runs `gofmt`, `go vet`, unit tests (with `-race` and 32-bit checks), the end-to-end suite on `amd64` and `arm64`, and `e2e-oldest` (the home stack on Docker 25.0 DinD) |
| `.github/workflows/release.yml` | On a `v*.*.*` tag, publishes the image to `ghcr.io/xrvo/hearthgate` and creates the GitHub release |
| `tests/e2e/run.sh` | Runs home's compose file and the edge the UI gives on one Docker host, set up and driven through the UI; the cases are in `tests/e2e/cases/` |
| `tests/e2e/dind.sh` | Runs `run.sh` inside a Docker-in-Docker sandbox to test a Docker daemon restart, the `iptables`/`nftables` backends and the README's host firewall rule |

## Running the tests

```sh
go vet ./... && go test ./...
bash tests/e2e/run.sh
```

`go test ./...` also runs the UI's tests, which cover its security properties (the Content-Security-Policy, sign-in and CSRF, secrets in live updates and the support bundle) as well as its pages, and the renderers' goldens and hostile-input tables. The end-to-end test needs Docker with Compose, a kernel with WireGuard, curl and tar, and host ports 443, 80, 8484 and 51820 free. It creates the real `hearthgate-*` networks, so don't run it on a machine hosting a live deployment. `KEEP=1` leaves everything running for inspection, and `CASES='10-*'` runs only the matching cases. The script builds its image with `--build-arg GO_TAGS=e2e`, which makes the UI's own waits ten times shorter and shows "Test timing" in the footer; release and compose builds never set the tag.

The end-to-end test runs on a Linux engine with the iptables firewall backend and, via `tests/e2e/dind.sh`, with Docker's nftables firewall backend and a Docker daemon restart (inside a Docker-in-Docker sandbox that leaves your host's Docker daemon, firewall and containers untouched: `bash tests/e2e/dind.sh` or `bash tests/e2e/dind.sh nftables`). CI runs the nftables one, with the daemon restart, every Monday and on demand (the Weekly workflow in the Actions tab). It also passes on Docker Desktop for Mac on Apple Silicon, with Homebrew's bash (`run.sh` needs bash 4.4 or later and says so). Rootless Docker has been tested by hand on a real server, not with the end-to-end test. It passes on Docker Desktop for Windows (WSL 2) too, run from Git Bash: `bash tests/e2e/run.sh`. If Docker there can't publish UDP 51820 ("forbidden by its access permissions"), Windows has reserved the port: restart the winnat service from an administrator PowerShell (`net stop winnat`, then `net start winnat`).

To run the home stack with your own build, give the image the name `docker-compose.yml` uses, so Compose finds it locally and does not pull the release:

```sh
docker build -t "$(sed -n 's/^ *image: \(ghcr\.io\/xrvo\/hearthgate:.*\)/\1/p' docker-compose.yml)" .
```

## Rules for changes

1. **Stock images, and no scripts in compose.** Both stacks run `linuxserver/wireguard`, Caddy and nginx as published, plus the Hearthgate image at home. No `command:` that runs a shell, no entrypoint scripts, no mounted scripts, no YAML anchors — with one test-guarded exception: home `wireguard`'s fixed inline reload watcher `command:` in `docker-compose.yml` (guarded by `TestWireGuardWatcher`, with no settings interpolated; a stopgap until an API push replaces it). Each hardening line says why at the end: `# hardening: …` for a power taken away, `# needed: …` for one given back. `TestComposeFilesFollowTheRules` and `TestHardeningLinesSayWhy` check both compose files.
2. **One volume per consumer, read-only.** At home each stock container mounts only its own config volume, read-only, at a path its image doesn't have, so Docker never seeds it from the image; Hearthgate alone writes them, atomically, through `internal/project`'s `Volumes`. On the VPS each service mounts only its own directory, read-only. Nothing else is shared between containers, with one test-guarded exception: the `caddy-logs` volume, written by `caddy` and mounted read-only in `hearthgate` (guarded by `TestComposeFilesFollowTheRules` in `internal/render/compose_mounts_test.go`).
3. **Validate before you render.** Every value from the settings that reaches a rendered file or a command run over SSH is checked against a strict grammar in `internal/config` first, and the renderers check again. A new setting needs hostile cases in the tests of every renderer it reaches. `wg0.conf`'s one hook (`PreUp` at home, `PostUp` on the edge) runs as root: it stays the fixed `iptables-restore --noflush` line, with no value from the settings in it.
4. **Firewall and proxy changes need a test that fails without them.** The rules goldens and `TestHomeRulesAllowOnlyTheTwoPaths` / `TestEdgeRulesForwardOnlyNginxAndTheAgentRange` hold what may connect to what; for anything that changes that, add a `refuse` line to the end-to-end cases too. Showing that the allowed path works is not enough.
5. **Nothing about home goes to the edge unless the edge needs it to function.** The edge's files hold no published hostname, home container name or home key; `TestEdgeFilesHoldNoHomeSecret` checks this.
6. **Rendering stays deterministic.** The same settings and keys give byte-identical files: Review compares them to decide what changed and which restart it needs, and edge nginx's hash covers them.
7. **Hearthgate runs no outside program.** The image has no shell; SSH goes through `golang.org/x/crypto/ssh`, never `ssh`. Commands sent to the VPS are built from constants and validated, quoted values.
8. **Pin upstream by version tag, never by digest.** See [Upstream versions](#upstream-versions); `TestUpstreamImagesPinnedByVersionTag` checks the tag levels.

## Upstream versions

Each upstream image and tool is pinned by a version tag at the level where upstream ships only fixes, so patch releases arrive on their own and breaking changes do not. Move a tag by hand when its line ends:

| Upstream | Where | Tag | Bump by hand |
| --- | --- | --- | --- |
| WireGuard | `docker-compose.yml` (`wireguard` service and `HEARTHGATE_WIREGUARD_IMAGE`) | `linuxserver/wireguard:1.0.20260223` | When a new wireguard-tools release ships: linuxserver publishes it under a new `1.0.<date>` tag. Their weekly rebuilds of the current release, with Alpine fixes, arrive under the same tag. |
| nginx | `docker-compose.yml` (`HEARTHGATE_NGINX_IMAGE`, for the edge) | `nginx:1.30-alpine` | **Once a year.** nginx replaces its stable branch, the even minor, about every April. Move to the new one (`1.32`), never to an odd mainline minor. |
| Caddy | `docker-compose.yml` (`caddy` service) | `caddy:2.11-alpine` | When a new minor ships, read its [release notes](https://github.com/caddyserver/caddy/releases) for changes that affect the generated `caddy.json` before moving to it. |
| Go | `Dockerfile` | `golang:1.27-alpine` | When a new Go release ships. Move the `go` line in `go.mod` with it. The tag brings patch releases; when one fixes a vulnerability CI reports, raise the patch in that `go` line too, so nothing builds with an older one. |
| govulncheck | `.github/workflows/ci.yml` (`unit` job) | `golang.org/x/vuln/cmd/govulncheck@v1.11.0` | When a new version ships. CI runs it with `go run`, so it is not in `go.mod`; its vulnerability data is always current. |

The edge runs the WireGuard and nginx images named in the `hearthgate` service's environment; a test ties the WireGuard one to the home service's. After moving any of them, run the end-to-end test; CI runs it on both `amd64` and `arm64`.

The GitHub Actions in `.github/workflows` are pinned by full commit SHA, with the version in a comment, so a moved tag can't change what CI or a release runs. Dependabot (`.github/dependabot.yml`) opens one pull request a week when any of them has a new release; read its changelog before merging, above all for the actions in `release.yml`, which publish the image.

## Releasing

1. Set the `hearthgate` service's `image:` line in `docker-compose.yml` to the new version (`ghcr.io/xrvo/hearthgate:0.2.0`) and merge that to `main`.
2. Tag that commit `v0.2.0` and push the tag.

The release workflow fails before publishing anything if the two versions differ.

## Documentation

The website and documentation at [hearthgate.io](https://hearthgate.io) are built from a separate repository, [xrvo/hearthgate-site](https://github.com/xrvo/hearthgate-site). The README is the overview; the site holds the detail it leaves out (the edge's files, agents, troubleshooting, configuration and the full security model), written from the source. A change to behaviour needs a change there too. That repository's README lists which page follows which file here. The pages most likely to need it are the quick start, the configuration reference and troubleshooting, which quotes the messages the UI shows.

## The web UI

The UI has no JavaScript toolchain and no web dependencies: one script, `cmd/web/static/app.js`, with no libraries and no build step, and one stylesheet. Pages work without the script. Templates escape everything, never mark data as HTML, and carry no inline `<script>` or `style=`, which the Content-Security-Policy would block and a test checks. A page that shows anything the VPS can influence shows it as escaped, capped text. New routes register themselves from their file's `init()`, and anything that writes goes through `internal/project`.

## Style

Go code is formatted with `gofmt`. It has two external dependencies, the YAML parser and `golang.org/x/crypto` (for SSH); please don't add another without discussing it first. Every rendered file that can hold a comment (all but `caddy.json`) starts with one saying Hearthgate writes it.

## License

Hearthgate is licensed under the [GNU Affero General Public License](LICENSE), version 3 or (at your option) any later version (`AGPL-3.0-or-later`). By contributing, you agree that your contributions are licensed under the same terms.
