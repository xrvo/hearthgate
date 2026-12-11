#!/usr/bin/env bash
# The end-to-end suite (run.sh) inside a privileged Docker-in-Docker sandbox,
# so that a Docker daemon restart (case 78) and Docker's other firewall
# backend can be tried without touching this host's Docker daemon, its
# firewall or its other containers. The sandbox is one container
# (hg-dind-<backend>, from docker:dind) with its own dockerd, network
# namespace and image store; the suite's ports 443, 80, 8484 and 51820 are
# opened in that namespace only, never published on this host.
#
#   tests/e2e/dind.sh               the iptables firewall backend
#   tests/e2e/dind.sh nftables      Docker's nftables firewall backend
#   CASES='10-*' tests/e2e/dind.sh  only the cases matching the glob
#   KEEP=1 tests/e2e/dind.sh        leave the sandbox running afterwards
#
# How it runs:
# - The repository is bind-mounted into the sandbox at the same path, so the
#   compose files' bind mounts (the stand-in VPS's home, case 70) resolve, and
#   run.sh runs inside the sandbox as a user with the repository owner's uid in
#   its docker group. Images this host already has are copied in first, so the
#   sandbox pulls only what is missing.
# - The sandbox's dockerd runs under a loop that starts it again whenever it
#   exits. Case 78's E2E_DAEMON_RESTART_CMD (run with E2E_DAEMON_RESTART=1)
#   sends that dockerd SIGTERM, waits for it to exit and for the next one to
#   answer: what `systemctl restart docker` does, and the runner, a separate
#   process in the sandbox, carries on.
# - After the suite, with the stacks still up, it checks the README's rule
#   against apps reaching the UI: before the rule, containers on
#   hearthgate-dmz and hearthgate-mgmt reach the UI's published port through
#   the engine's addresses; with the rule (the iptables command, or the nft
#   commands for the nftables backend, as Hearthgate logs them when its check
#   reaches the UI and as the README gives them, run as written) they don't,
#   while this host still reaches the UI at the sandbox's address, as a LAN
#   client would.
# - Then it removes the sandbox and its volume, which takes everything the
#   suite started with it.
# - Engines before 28 (DIND_IMAGE=docker:25.0-dind) load br_netfilter, which
#   is the host's kernel module: it stays loaded after the sandbox goes, and
#   case 80 on this host then skips its DROP-counter checks until
#   `sudo modprobe -r br_netfilter` (DK8).
set -euo pipefail

BACKEND=${1:-iptables}
case $BACKEND in
iptables | nftables) ;;
*) echo "usage: $0 [iptables|nftables]" >&2; exit 2 ;;
esac
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NAME=hg-dind-$BACKEND
DIND_IMAGE=${DIND_IMAGE:-docker:dind}
UID_E2E=$(stat -c %u "$ROOT" 2>/dev/null || stat -f %u "$ROOT")   # GNU stat, else BSD (macOS)
UI_PORT=8484
ALPINE=alpine:3.24
# The images the suite runs, copied in when this host has them.
PRELOAD="$ALPINE traefik/whoami:v1.11.0 golang:1.27-alpine
	$(sed -En 's/^ *(image|HEARTHGATE_[A-Z]*_IMAGE): *([^ ]*).*/\2/p' "$ROOT/docker-compose.yml" | grep -v '^ghcr.io/' | sort -u)"

sb() { docker exec "$NAME" "$@"; }

# teardown: the suite's work directory (removed as the sandbox's root, since
# some of it belongs to the containers' users), then the sandbox and its volume.
teardown() {
	docker exec "$NAME" rm -rf "$ROOT/tests/e2e/.work" >/dev/null 2>&1 || true
	docker rm -fv "$NAME" >/dev/null 2>&1 || true
}
cleanup() {
	if [ "${KEEP:-}" = 1 ]; then
		echo "KEEP=1: leaving the sandbox $NAME running (docker rm -fv $NAME removes it)"
		return
	fi
	teardown
}

echo "== Starting the sandbox $NAME ($BACKEND firewall backend)"
teardown
trap cleanup EXIT
# dind prepares the container for a nested dockerd (cgroups, mounts), then
# runs the loop; --init reaps what the restarted dockerd leaves behind. The
# nftables backend needs the nft tool, which docker:dind doesn't ship.
# Engines before 28.2 have no --firewall-backend flag; iptables is their only
# backend and every engine's default, so the flag is passed for nftables only.
pre=: fw=
[ "$BACKEND" = nftables ] && pre='apk add -q --no-cache nftables >/dev/null' fw=--firewall-backend=nftables
docker run -d --privileged --init --name "$NAME" -e DOCKER_TLS_CERTDIR= \
	-v "$ROOT:$ROOT" --entrypoint dind "$DIND_IMAGE" sh -c "$pre; while :; do
		dockerd --host=unix:///var/run/docker.sock $fw >>/var/log/dockerd.log 2>&1
		sleep 1
	done" >/dev/null
for _ in $(seq 1 60); do sb docker info >/dev/null 2>&1 && break; sleep 1; done
sb docker info >/dev/null || { echo "the sandbox's dockerd did not start" >&2; sb tail -20 /var/log/dockerd.log >&2; exit 1; }
echo "inner engine: Docker $(sb docker version -f '{{.Server.Version}}'), $(sb docker info -f '{{.FirewallBackend.Driver}}' 2>/dev/null || echo "$BACKEND") firewall backend"

# The runner's tools, its user, and the restart command case 78 runs with sudo.
sb apk add -q --no-cache bash curl coreutils findutils diffutils grep sed gawk tar sudo >/dev/null
sb adduser -D -u "$UID_E2E" e2e >/dev/null
sb addgroup e2e docker >/dev/null
docker exec -i "$NAME" sh -c 'cat > /usr/local/bin/hg-restart-dockerd' <<'EOF'
#!/bin/sh
# Restart the sandbox's dockerd: SIGTERM, wait for it to exit, then for the
# one the loop starts to answer.
pid=$(cat /var/run/docker.pid) || exit 1
kill "$pid" || exit 1
while kill -0 "$pid" 2>/dev/null; do sleep 1; done
for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done
exit 1
EOF
sb sh -c 'chmod 755 /usr/local/bin/hg-restart-dockerd && echo "e2e ALL=(root) NOPASSWD: /usr/local/bin/hg-restart-dockerd" > /etc/sudoers.d/e2e'

have=()
for img in $PRELOAD; do docker image inspect "$img" >/dev/null 2>&1 && have+=("$img"); done
if [ "${#have[@]}" -gt 0 ]; then
	echo "copying ${#have[@]} images into the sandbox"
	docker save "${have[@]}" | docker exec -i "$NAME" docker load >/dev/null
fi

echo "== The suite, inside the sandbox"
set +e
docker exec -u e2e -w "$ROOT" -e KEEP=1 -e CASES="${CASES:-*}" -e E2E_DAEMON_RESTART=1 \
	-e E2E_DAEMON_RESTART_CMD="sudo /usr/local/bin/hg-restart-dockerd" "$NAME" bash tests/e2e/run.sh
suite=$?
set -e

# ---------------------------------------------------------------------------
# The README's rule against apps reaching the UI.
PASS=0 FAIL=0
pass() { PASS=$((PASS + 1)); echo "  ok    $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL  $1"; }
# reach <network> <address>: a container on the network fetches the UI's sign-in page at the address.
reach() { sb docker run --rm --network "$1" "$ALPINE" wget -q -T 4 --no-check-certificate -O /dev/null "https://$2:$UI_PORT/login" >/dev/null 2>&1; }
# from_lan: this host fetches the UI's sign-in page at the sandbox's address.
from_lan() { curl -sk --max-time 5 -o /dev/null -w '%{http_code}' "https://$SB_IP:$UI_PORT/login" | grep -q '^200$'; }
# The network's gateway is its bridge's address in the sandbox: engines before
# 27 leave IPAM.Config's Gateway empty when the compose file sets only a subnet.
gateway() {
	local id
	id=$(sb docker network inspect "$1" -f '{{.Id}}')
	sb ip -4 -o addr show "br-${id:0:12}" | awk '{sub(/\/.*/, "", $4); print $4; exit}'
}

echo
echo "== The README's rule for the $BACKEND backend: apps on dmz and mgmt don't reach the UI"
SB_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$NAME" | awk '{print $1}')
# The commands come from Hearthgate's own warning (monitor.UIReachRules and
# UIReachNftRules, the Dashboard's text), which it logs once its check, 30 s
# after start and then every 5 minutes, reaches the UI; they must equal the
# README's.
if [ "$BACKEND" = nftables ]; then
	readme_rule=$(sed -n '/^```sh$/,/^```$/p' "$ROOT/README.md" | grep '^nft ' || true)
	if sb iptables -nL DOCKER-USER >/dev/null 2>&1; then echo "  (note: a DOCKER-USER chain exists)"; else echo "  (no DOCKER-USER chain with this backend)"; fi
else
	readme_rule=$(grep -E '^iptables -I (DOCKER-USER|INPUT) ' "$ROOT/README.md" || true)
fi
hg=$(sb docker ps -q --filter label=com.docker.compose.project=hearthgate-e2e --filter label=com.docker.compose.service=hearthgate | head -1)
warning=
for _ in $(seq 1 70); do
	[ -n "$hg" ] || break
	warning=$(sb docker logs "$hg" 2>&1 | grep "WARNING: the UI's published port answers" | tail -1 || true)
	[ -n "$warning" ] && break
	sleep 5
done
nftmark="; with Docker's nftables firewall backend, instead: "
if [ "$BACKEND" = nftables ]; then
	rule=$(printf '%s\n' "$warning" | sed -n "s/.*$nftmark//p" | sed 's/ && /\n/g')
else
	rule=$(printf '%s\n' "$warning" | sed -n "s/.*Block them on the Docker host: \(.*\)$nftmark.*/\1/p" | sed 's/ && /\n/g')
fi
if [ -z "$rule" ]; then
	fail "Hearthgate logs the $BACKEND rule when apps can reach the UI (container ${hg:-not found})"
elif [ "$rule" != "$readme_rule" ]; then
	fail "Hearthgate's $BACKEND rule is the README's"
	printf '    Hearthgate:\n%s\n    README:\n%s\n' "$rule" "$readme_rule"
else
	pass "Hearthgate's $BACKEND rule, from its log, is the README's"
fi
targets=()
if ! sb docker network inspect hearthgate-dmz hearthgate-mgmt >/dev/null 2>&1 || ! from_lan; then
	fail "the home stack is up and the UI answers this host at $SB_IP:$UI_PORT (the suite left it down; rule not checked)"
elif [ -z "$rule" ]; then
	fail "the $BACKEND rule to check (none from Hearthgate's log)"
else
	targets=("hearthgate-dmz $(gateway hearthgate-dmz)" "hearthgate-dmz $SB_IP" "hearthgate-mgmt $(gateway hearthgate-mgmt)" "hearthgate-mgmt $SB_IP")
	for t in "${targets[@]}"; do
		[ -n "${t#* }" ] || { fail "the gateway of ${t% } (not found; rule not checked)"; targets=(); break; }
	done
	for t in "${targets[@]}"; do
		set -- $t
		if reach "$1" "$2"; then pass "without the rule, an app on $1 reaches the UI at $2:$UI_PORT"; else fail "without the rule, an app on $1 reaches the UI at $2:$UI_PORT (nothing to block)"; fi
	done
	echo "  Hearthgate's rule, run as written:"
	ok=1
	while IFS= read -r line; do
		echo "    $line"
		sb sh -c "$line" || ok=0
	done <<<"$rule"
	if [ "$ok" = 1 ]; then pass "the rule is accepted"; else fail "the rule is accepted"; fi
	for t in "${targets[@]}"; do
		set -- $t
		if reach "$1" "$2"; then fail "with the rule, an app on $1 can't reach the UI at $2:$UI_PORT"; else pass "with the rule, an app on $1 can't reach the UI at $2:$UI_PORT"; fi
	done
	if from_lan; then pass "with the rule, the UI still answers this host (a LAN client) at $SB_IP:$UI_PORT"; else fail "with the rule, the UI still answers this host at $SB_IP:$UI_PORT"; fi
	if reach bridge "$SB_IP"; then pass "with the rule, the UI still answers a container on the engine's default bridge"; else fail "with the rule, the UI still answers a container on the engine's default bridge"; fi
fi
echo "rule check: $PASS passed, $FAIL failed"
echo
echo "sandbox $NAME ($BACKEND): suite exit $suite, rule check $PASS passed, $FAIL failed"
[ "$suite" = 0 ] && [ "$FAIL" = 0 ]
