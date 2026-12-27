#!/usr/bin/env bash
# End-to-end test: the home stack from docker-compose.yml, set up and driven
# through the web UI over HTTP as a user would, and the edge stack the UI
# gives for the VPS, run on the same Docker engine as a stand-in VPS.
#
# Needs Docker with Compose v2, a kernel with WireGuard, curl and tar, and
# ports 80, 443, 8484 and 51820 free on this host: the edge serves 443 and 80
# and home's UI 8484, as on a real install. It creates the networks
# hearthgate-dmz, hearthgate-mgmt, hearthgate-lan and hearthgate-edge, so do
# not run it on a machine that hosts a real Hearthgate deployment.
#
# On macOS (Docker Desktop): bash 4.4 or later is needed (macOS ships 3.2):
# `brew install bash`, then run it with that bash first on PATH, e.g.
# `PATH="$(brew --prefix)/bin:$PATH" tests/e2e/run.sh`. The rest works with
# the system's tools (BSD grep, sed and stat; shasum for SHA-256); GNU
# coreutils and grep are not needed. Desktop's VM hides the engine's /proc,
# so case 20's capability check skips there.
#
# On Windows (Docker Desktop, WSL 2): run it from Git Bash. If UDP 51820
# can't be published ("forbidden by its access permissions"), Windows has
# reserved it: `net stop winnat` and `net start winnat` as administrator.
#
#   tests/e2e/run.sh              run every case and clean up
#   KEEP=1 tests/e2e/run.sh       leave everything running for inspection
#   CASES='10-*' tests/e2e/run.sh run only the cases matching the glob
#   E2E_LIVE_ACME=1 tests/e2e/run.sh  also switch case 90's certificates to Let's Encrypt's
#                                  staging CA and back (Caddy reaches the internet; about 4 min)
#
# The cases are tests/e2e/cases/*.sh, sourced in name order into this shell,
# so each one sees what the earlier ones set up (lib.sh lists the helpers).
set -euo pipefail

# The tools the suite needs, checked before anything starts. The cases use
# empty arrays under `set -u`, which bash before 4.4 rejects.
if [ "${BASH_VERSINFO[0]}" -lt 4 ] || { [ "${BASH_VERSINFO[0]}" = 4 ] && [ "${BASH_VERSINFO[1]}" -lt 4 ]; }; then
	echo "the e2e needs bash 4.4 or later (this is $BASH_VERSION); on macOS: brew install bash," >&2
	echo "then PATH=\"\$(brew --prefix)/bin:\$PATH\" $0" >&2
	exit 2
fi
for tool in docker curl tar awk sed grep; do
	command -v "$tool" >/dev/null 2>&1 || { echo "the e2e needs $tool on PATH" >&2; exit 2; }
done
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
	echo "the e2e needs sha256sum or shasum on PATH" >&2
	exit 2
fi

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
E2E="$ROOT/tests/e2e"
RUN="$E2E/.work"                  # everything a run writes
WORK="$RUN/home"                  # home's directory: nothing but docker-compose.yml
EDGE_DIR="$RUN/vps/hearthgate"    # the edge directory on the stand-in VPS
HOME_PROJECT=hearthgate-e2e
EDGE_PROJECT=hearthgate-e2e-edge
ALPINE=alpine:3.24
WHOAMI=traefik/whoami:v1.11.0
UI_PORT=8484
. "$E2E/lib.sh"

# The VPS address home is given: the engine's address on its default bridge,
# where the edge's published ports answer to home's containers.
HOST_IP=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')
HOME_VOL_WG="${HOME_PROJECT}_wireguard"
HOME_VOL_CADDY="${HOME_PROJECT}_caddy"

# teardown removes everything a run creates. It works by project and
# container name, so it also clears what an interrupted or KEEP=1 run left.
teardown() {
	docker rm -f e2e-app >/dev/null 2>&1 || true
	# The SSH cases' stand-in VPS, agents (case 73's e2e-alt), case 80's probes, case 95's proxy, and the edge they install (project hearthgate-edge).
	docker rm -f e2e-vps e2e-agent e2e-alt e2e-probe-dmz e2e-probe-mgmt e2e-probe-edge e2e-probe-nginx e2e-proxy >/dev/null 2>&1 || true
	docker compose -p hearthgate-edge down -v --remove-orphans >/dev/null 2>&1 || true
	docker compose -p "$EDGE_PROJECT" down -v --remove-orphans >/dev/null 2>&1 || true
	docker compose -p "$HOME_PROJECT" down -v --remove-orphans >/dev/null 2>&1 || true
	docker network rm e2e-proxy >/dev/null 2>&1 || true # case 95's, once home is off it
	rm -rf "$RUN"
}
cleanup() {
	if [ "${KEEP:-}" = 1 ]; then
		echo "KEEP=1: leaving the stacks running; home is $WORK, the edge $EDGE_DIR"
		return
	fi
	teardown
}
case_files=()
for case in "$E2E"/cases/${CASES:-*}.sh; do
	if [ -e "$case" ]; then case_files+=("$case"); fi
done
if [ "${#case_files[@]}" = 0 ]; then
	echo "no e2e cases matched CASES='${CASES:-*}'" >&2
	exit 2
fi

trap cleanup EXIT

echo "== Building the image"
teardown
for port in 80 443 "$UI_PORT"; do
	if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
		echo "port $port is in use on this host: the e2e needs it free" >&2
		exit 2
	fi
done
docker build -q --build-arg GO_TAGS=e2e -t hearthgate:e2e "$(hostpath "$ROOT")" >/dev/null
# Home's directory holds the compose file as shipped, with the image built here.
mkdir -p "$WORK"
sed "s|ghcr.io/[^ ]*hearthgate:[^ ]*|hearthgate:e2e|" "$ROOT/docker-compose.yml" > "$WORK/docker-compose.yml"
ui_use "https://localhost:$UI_PORT" "$RUN/ui.jar"

for case in "${case_files[@]}"; do
	. "$case"
done

echo
echo "$PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" = 0 ]
