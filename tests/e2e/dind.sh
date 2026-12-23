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
# - After the suite, with the stacks still up, it checks the README's rules
#   against containers reaching the UI: the nft and the iptables commands, each
#   on whichever backend the sandbox has, run as written. Before them,
#   containers on hearthgate-dmz, on hearthgate-mgmt, on Docker's default
#   bridge, and on a network of their own beside hearthgate-dmz reach the UI's
#   published port through the engine's addresses; with them none does, over
#   IPv4 or IPv6, while a LAN client and the engine's host still do.
# - Then it removes the sandbox and its volume, which takes everything the
#   suite started with it.
# - Engines before 28 (DIND_IMAGE=docker:25.0-dind) load br_netfilter, which
#   is the host's kernel module: it stays loaded after the sandbox goes, and
#   case 80 on this host then skips its DROP-counter checks until
#   `sudo modprobe -r br_netfilter`.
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
# The runner user gets the checkout owner's uid: never root's.
if [ "$UID_E2E" = 0 ]; then
	echo "$ROOT belongs to root (uid 0); run the suite from a checkout a normal user owns" >&2
	exit 2
fi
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
# nftables backend needs the nft tool, which docker:dind doesn't ship; the
# check of the README's nft rules needs it on either backend.
# Engines before 28.2 have no --firewall-backend flag; iptables is their only
# backend and every engine's default, so the flag is passed for nftables only.
pre='apk add -q --no-cache nftables >/dev/null' fw=
[ "$BACKEND" = nftables ] && fw=--firewall-backend=nftables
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
docker exec -u e2e -w "$ROOT" -e KEEP=1 -e CASES="${CASES:-*}" -e E2E_STRICT="${E2E_STRICT:-}" \
	-e E2E_DAEMON_RESTART=1 -e E2E_DAEMON_RESTART_CMD="sudo /usr/local/bin/hg-restart-dockerd" "$NAME" bash tests/e2e/run.sh
suite=$?
set -e

# ---------------------------------------------------------------------------
# The README's rules against containers reaching the UI.
PASS=0 FAIL=0
pass() { PASS=$((PASS + 1)); echo "  ok    $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL  $1"; }
# reach <container> <address>: the container fetches the UI's sign-in page at the address.
reach() { sb docker exec "$1" wget -q -T 3 --no-check-certificate -O /dev/null "https://$2:$UI_PORT/login" >/dev/null 2>&1; }
# from_lan: this host fetches the UI's sign-in page at the sandbox's address.
from_lan() { curl -sk --max-time 5 -o /dev/null -w '%{http_code}' "https://$SB_IP:$UI_PORT/login" | grep -q '^200$'; }
# from_lan6: a container beside the sandbox does, over IPv6. Docker turns IPv6
# off on a bridge without it, and only a privileged container can turn it on.
from_lan6() {
	docker run --rm --privileged "$ALPINE" sh -c "sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0 && ip -6 addr add $LAN6::2/64 dev eth0 &&
		for _ in 1 2 3; do sleep 2; wget -q -T 3 --no-check-certificate -O /dev/null 'https://[$LAN6::1]:$UI_PORT/login' && exit 0; done; exit 1" >/dev/null 2>&1
}
# from_host <address>: the engine's own host does.
from_host() { sb curl -skf --max-time 5 -o /dev/null "https://$1:$UI_PORT/login"; }
# The network's gateway is its bridge's address in the sandbox: engines before
# 27 leave IPAM.Config's Gateway empty when the compose file sets only a subnet.
bridge_ip() { sb ip -4 -o addr show "$1" | awk '{sub(/\/.*/, "", $4); print $4; exit}'; }
gateway() {
	local id
	id=$(sb docker network inspect "$1" -f '{{.Id}}')
	bridge_ip "br-${id:0:12}"
}
# apps <reached|kept out> <when>: every container's way to the UI does, or doesn't, answer.
apps() {
	local t c addr what
	for t in "${targets[@]}"; do
		IFS='|' read -r c addr what <<<"$t"
		if reach "$c" "$addr"; then
			if [ "$1" = reached ]; then pass "$2, $what reaches the UI at $addr"; else fail "$2, $what can't reach the UI at $addr"; fi
		elif [ "$1" = reached ]; then fail "$2, $what reaches the UI at $addr (nothing to block)"; else pass "$2, $what can't reach the UI at $addr"; fi
	done
}
# run_lines <commands>: each line in the sandbox's shell, as written.
run_lines() {
	local line ok=0
	while IFS= read -r line; do sb sh -c "$line" || ok=1; done <<<"$1"
	return $ok
}
# check_rules <nft|iptables> <commands> <the commands that remove them>
check_rules() {
	local a
	echo "-- the $1 rules, run as written:"
	sed 's/^/    /' <<<"$2"
	if run_lines "$2"; then pass "the $1 rules are accepted"; else fail "the $1 rules are accepted"; fi
	apps "kept out" "with the $1 rules"
	if from_lan; then pass "with the $1 rules, a LAN client still reaches the UI at $SB_IP"; else fail "with the $1 rules, a LAN client still reaches the UI at $SB_IP"; fi
	if from_lan6; then pass "with the $1 rules, a LAN client still reaches the UI at [$LAN6::1]"; else fail "with the $1 rules, a LAN client still reaches the UI at [$LAN6::1]"; fi
	for a in 127.0.0.1 "$SB_IP" '[::1]' "[$LAN6::1]"; do
		if from_host "$a"; then pass "with the $1 rules, the host itself still reaches the UI at $a"; else fail "with the $1 rules, the host itself still reaches the UI at $a"; fi
	done
	if run_lines "$2" && run_lines "$3" && { [ "$1" = nft ] || run_lines "$3"; }; then
		pass "the $1 rules can be added twice and removed as the README says"
	else
		fail "the $1 rules can be added twice and removed as the README says"
	fi
	apps reached "with the $1 rules removed"
}

echo
echo "== The README's rules ($BACKEND backend): no container reaches the UI"
SB_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$NAME" | awk '{print $1}')
LAN6=fd00:4867:1 OWN6=fd00:4867:2   # the LAN's IPv6 prefix, given to the sandbox's eth0, and the app's own network's
# The commands are the README's, run as written but for the LAN interface's
# name, which the reader puts in (internal/render's TestReadmeMatchesUI keeps
# them well-formed, with the port Hearthgate uses).
lan_if=$(sb ip route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p;q')
readme=$(sed -n '/^```sh$/,/^```$/p' "$ROOT/README.md" | sed "s/\beth0\b/$lan_if/g")
nft_rules=$(grep '^nft ' <<<"$readme" || true)
ipt_rules=$(grep -E '^ip6?tables ' <<<"$readme" || true)
nft_remove=$(grep -o '`nft delete table [^`]*`' "$ROOT/README.md" | tr -d '`' | head -1 || true)
if [ -z "$nft_rules" ] || [ -z "$ipt_rules" ] || [ -z "$nft_remove" ]; then
	fail "the README gives the nft and iptables rules and says how to remove them"
elif ! sb docker network inspect hearthgate-dmz hearthgate-mgmt >/dev/null 2>&1 || ! from_lan; then
	fail "the home stack is up and the UI answers this host at $SB_IP:$UI_PORT (the suite left it down; rules not checked)"
elif ! {
	sb sysctl -qw "net.ipv6.conf.$lan_if.disable_ipv6=0" net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.forwarding=1 &&
		sb ip -6 addr replace "$LAN6::1/64" dev "$lan_if" &&
		sb docker network create --ipv6 --subnet 10.77.0.0/24 --subnet "$OWN6::/64" hg-own &&
		sb docker run -d --name hg-app-dmz --network hearthgate-dmz "$ALPINE" sleep 3600 &&
		sb docker run -d --name hg-app-mgmt --network hearthgate-mgmt "$ALPINE" sleep 3600 &&
		sb docker run -d --name hg-app-bridge "$ALPINE" sleep 3600 &&
		sb docker run -d --name hg-app-own --network hg-own "$ALPINE" sleep 3600 &&
		sb docker network connect hearthgate-dmz hg-app-own
} >/dev/null; then
	fail "the apps to check the rules with start"
else
	targets=(
		"hg-app-dmz|$(gateway hearthgate-dmz)|an app on hearthgate-dmz" "hg-app-dmz|$SB_IP|an app on hearthgate-dmz"
		"hg-app-mgmt|$(gateway hearthgate-mgmt)|an app on hearthgate-mgmt" "hg-app-mgmt|$SB_IP|an app on hearthgate-mgmt"
		"hg-app-own|$(gateway hg-own)|an app on hearthgate-dmz and its own network" "hg-app-own|$(gateway hearthgate-dmz)|an app on hearthgate-dmz and its own network"
		"hg-app-own|$SB_IP|an app on hearthgate-dmz and its own network" "hg-app-own|[$OWN6::1]|an app on hearthgate-dmz and its own network"
		"hg-app-bridge|$(bridge_ip docker0)|a container on the default bridge" "hg-app-bridge|$SB_IP|a container on the default bridge"
	)
	apps reached "without rules"
	check_rules nft "$nft_rules" "$nft_remove"
	check_rules iptables "$ipt_rules" "$(sed 's/ -I / -D /' <<<"$ipt_rules")"
fi
echo "rule check: $PASS passed, $FAIL failed"
echo
echo "sandbox $NAME ($BACKEND): suite exit $suite, rule check $PASS passed, $FAIL failed"
[ "$suite" = 0 ] && [ "$FAIL" = 0 ]
