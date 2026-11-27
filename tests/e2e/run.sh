#!/usr/bin/env bash
# End-to-end test: runs the home and edge stacks on one Docker host and checks
# that traffic flows where it should and nowhere else.
#
# Needs Docker with Compose v2 and a kernel with WireGuard. It creates the
# networks hearthgate-dmz, hearthgate-mgmt and hearthgate-agents, so do not run
# it on a machine that hosts a real Hearthgate deployment.
#
#   tests/e2e/run.sh          run and clean up
#   KEEP=1 tests/e2e/run.sh   leave everything running for inspection
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/tests/e2e/.work"
# T is how much faster the e2e image runs the web UI's own waits (monitor.Scale 0.1, built with GO_TAGS=e2e).
# ew <seconds> is such a wait shrunk by T (at least 3 s). Waits on things the UI does not control (container
# starts, WireGuard handshakes, the gateway status file, network timeouts) stay as they are.
T=10
ew() { local n=$(( ($1 + T - 1) / T )); echo $(( n < 3 ? 3 : n )); }
HTTPS_PORT=18443
HTTP_PORT=18080
WG_PORT=51821
AGENT_PORT=19090
SSH_PORT=12222
EDGE_SSH_PORT=12224
HOME_IP=10.210.0.2
DMZ_IP=10.210.1.2
MGMT_IP=10.210.2.2

DOCKER_CLI=docker:29-cli
ALPINE=alpine:3.24
WHOAMI=traefik/whoami:v1.11.0
# ctl is run directly here, not through Compose, so hand it the images
# that docker-compose.yml names for the edge, as Compose would.
WIREGUARD=$(sed -n 's/^x-wireguard: &wireguard //p' "$ROOT/docker-compose.yml")
NGINX=$(sed -n 's/^x-nginx: &nginx //p' "$ROOT/docker-compose.yml")
IMAGES=(-e "HEARTHGATE_WIREGUARD_IMAGE=$WIREGUARD" -e "HEARTHGATE_NGINX_IMAGE=$NGINX")

# Git Bash on Windows rewrites arguments that look like paths; turn that off
# and hand Docker a path it understands.
export MSYS_NO_PATHCONV=1
hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }
WORK_MOUNT=$(hostpath "$WORK")

home() { (cd "$WORK" && docker compose -p hearthgate-e2e "$@"); }
edge() { (cd "$WORK/generated/edge" && docker compose -p hearthgate-e2e-edge "$@"); }
ctl()  { docker run --rm --add-host host.docker.internal:host-gateway -v "$WORK_MOUNT:/work" -v "$WORK_MOUNT/edgekeys:/ssh:ro" "${IMAGES[@]}" --entrypoint ctl hearthgate:e2e "$@"; }

# teardown removes everything a run creates. It works by project name, so it
# also clears what an earlier, interrupted or KEEP=1 run left behind.
teardown() {
	docker rm -f e2e-app e2e-agent e2e-sshd e2e-edge-ssh e2e-wiz-ui e2e-wiz-edge >/dev/null 2>&1 || true
	docker compose -p hearthgate-e2e down -v --remove-orphans >/dev/null 2>&1 || true
	docker compose -p hearthgate-e2e-edge down -v --remove-orphans >/dev/null 2>&1 || true
	docker compose -p hearthgate-e2e-nossh down -v --remove-orphans >/dev/null 2>&1 || true
	# Generated files may belong to the container user, so remove them from a container.
	docker run --rm -v "$WORK_MOUNT:/w" "$ALPINE" sh -c 'rm -rf /w/generated /w/.env /w/push /w/nossh /w/edgekeys /w/wizard /w/wiz2' >/dev/null 2>&1 || true
	docker volume rm -f e2e-wiz-data >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
cleanup() {
	if [ "${KEEP:-}" = 1 ]; then
		echo "KEEP=1: leaving the stacks running; work dir is $WORK"
		return
	fi
	teardown
}
trap cleanup EXIT

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "  ok    $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL  $1"; }
# expect <description> <command...>: the command must succeed.
expect() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
# says <description> <text> <output>: the output must contain the text.
says() { if echo "$3" | grep -qF -- "$2"; then pass "$1"; else fail "$1"; echo "$3"; fi; }
# refuse <description> <command...>: the command must fail.
refuse() { local d=$1; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else pass "$d"; fi; }

echo "== Building the image and rendering the configuration"
teardown
mkdir -p "$WORK/edgekeys"
cp "$ROOT/docker-compose.yml" "$ROOT/tests/e2e/docker-compose.override.yml" "$WORK/"
# Run the image built here in place of the published one.
sed -i "s|ghcr.io/[^ ]*|hearthgate:e2e|" "$WORK/docker-compose.yml"
# Z6: the UI container reaches the edge's sshd through the host.
printf '  hearthgate:\n    extra_hosts:\n      - "host.docker.internal:host-gateway"\n' >> "$WORK/docker-compose.override.yml"
cat > "$WORK/hearthgate.yml" <<EOF
edge:
  address: host.docker.internal
  ssh: root@host.docker.internal
  ssh_port: $EDGE_SSH_PORT
  wireguard_port: $WG_PORT
  https_port: $HTTPS_PORT
  http_port: $HTTP_PORT
publish:
  app.e2e.test: e2e-app:80
agents:
  probe: {target: "e2e-agent:80", listen: $AGENT_PORT}
tls:
  ca: internal
EOF
docker build -q --build-arg GO_TAGS=e2e -t hearthgate:e2e "$(hostpath "$ROOT")" >/dev/null
ctl init

# Home first, as the quick start has it: the gateway must come up and keep
# trying while there is no edge to connect to yet.
echo "== Starting home, then the edge"
home up -d gateway caddy stream
# ctl's install script records in the edge's .env who owns its files; the edge
# is started here without it, so record them as Docker sees them on this host.
docker run --rm -v "$WORK_MOUNT/generated/edge:/e:ro" "$ALPINE" sh -c 'echo HEARTHGATE_PUID=$(stat -c %u /e/tunnel/wg0.conf); echo HEARTHGATE_PGID=$(stat -c %g /e/tunnel/wg0.conf)' > "$WORK/generated/edge/.env"
edge up -d
docker run -d --name e2e-app --network hearthgate-dmz "$WHOAMI" >/dev/null
docker run -d --name e2e-agent --network hearthgate-agents "$WHOAMI" >/dev/null

echo "== Waiting for the tunnel"
handshake=0
for _ in $(seq 1 30); do
	handshake=$(edge exec -T tunnel wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}' || true)
	[ "${handshake:-0}" -gt 0 ] 2>/dev/null && break
	sleep 2
done
if [ "${handshake:-0}" -gt 0 ] 2>/dev/null; then
	pass "WireGuard handshake completed"
else
	fail "WireGuard handshake completed"
	echo "--- gateway logs"; home logs --tail 40 gateway || true
	echo "--- tunnel logs"; edge logs --tail 40 tunnel || true
fi

echo "== Public path: internet -> edge -> tunnel -> gateway -> app"
fetch() { curl -sk --max-time 10 --resolve "app.e2e.test:$HTTPS_PORT:127.0.0.1" "https://app.e2e.test:$HTTPS_PORT/"; }
body=""
for _ in $(seq 1 20); do
	body=$(fetch || true)
	echo "$body" | grep -q '^Hostname:' && break
	sleep 2
done
if echo "$body" | grep -q '^Hostname:'; then
	pass "published app answers over HTTPS through the edge"
else
	fail "published app answers over HTTPS through the edge"
	echo "--- caddy logs"; home logs --tail 40 caddy || true
	echo "--- edge proxy logs"; edge logs --tail 40 proxy || true
fi
xff=$(echo "$body" | grep -i '^X-Forwarded-For:' | tr -d '\r' | awk '{print $2}' || true)
if [ -n "$xff" ] && [ "$xff" != "10.210.0.1" ]; then
	pass "app sees the client address ($xff), not the edge's tunnel address"
else
	fail "app sees the client address, not the edge's tunnel address (got '${xff}')"
fi
redirect=$(curl -sI --max-time 10 -H 'Host: app.e2e.test' "http://127.0.0.1:$HTTP_PORT/x" | tr -d '\r' | awk 'NR==1 {code=$2} tolower($1)=="location:" {loc=$2} END {print code, loc}' || true)
if [ "$redirect" = "301 https://app.e2e.test:$HTTPS_PORT/x" ]; then
	pass "plain HTTP redirects to HTTPS"
else
	fail "plain HTTP redirects to HTTPS (got '$redirect')"
fi

echo "== Monitoring path: hub on hearthgate-mgmt -> gateway -> tunnel -> agent"
on() { local net=$1; shift; docker run --rm --network "$net" "$ALPINE" "$@"; }
if on hearthgate-mgmt wget -qO- -T 8 "http://gateway:$AGENT_PORT/" 2>/dev/null | grep -q '^Hostname:'; then
	pass "hub reaches the edge agent at gateway:$AGENT_PORT"
else
	fail "hub reaches the edge agent at gateway:$AGENT_PORT"
	echo "--- stream logs"; home logs --tail 20 stream || true
	echo "--- edge proxy logs"; edge logs --tail 20 proxy || true
fi

echo "== What must not work"
for port in 22 53 80 2019 "$AGENT_PORT"; do
	refuse "edge cannot open home port $port" edge exec -T tunnel nc -z -w 3 "$HOME_IP" "$port"
done
expect "edge can open home port 443 (the one allowed port)" edge exec -T tunnel nc -z -w 3 "$HOME_IP" 443

refuse "published apps cannot reach edge agents through the gateway" on hearthgate-dmz nc -z -w 3 "$DMZ_IP" "$AGENT_PORT"
refuse "published apps cannot reach the TLS listener directly" on hearthgate-dmz nc -z -w 3 "$DMZ_IP" 443
refuse "hubs cannot reach the TLS listener directly" on hearthgate-mgmt nc -z -w 3 "$MGMT_IP" 443

tunnel_id=$(edge ps -q tunnel)
tunnel_agents_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "hearthgate-agents").IPAddress}}' "$tunnel_id")
refuse "edge agents cannot reach the agent listener (it is tunnel-only)" on hearthgate-agents nc -z -w 3 "$tunnel_agents_ip" "$AGENT_PORT"

# The WireGuard containers run as the owner of their read-only files, so
# linuxserver's start-up has nothing to chown and does not warn.
warned() { "$1" logs "$2" 2>&1 | grep -q 'Permissions could not be set'; }
refuse "the home gateway runs as its files' owner (no permissions warning)" warned home gateway
refuse "the edge tunnel runs as its files' owner (no permissions warning)" warned edge tunnel

# The proxies share a tunnel's network. They must not share its keys or its
# right to change the firewall.
refuse "caddy cannot read the home tunnel's keys" home exec -T caddy sh -c 'ls /etc/hearthgate | grep -q wg0'
refuse "the home stream proxy cannot read the tunnel's keys" home exec -T stream sh -c 'ls /etc/hearthgate | grep -q wg0'
refuse "the edge proxy cannot read the edge tunnel's keys" edge exec -T proxy sh -c 'ls /etc/hearthgate | grep -q wg0'
# Changing the firewall needs NET_ADMIN, so check the capability itself: the
# official Caddy and nginx images have no iptables to try it with.
net_admin='c=$(sed -n "s/^CapEff:[[:space:]]*//p" /proc/self/status); [ $(( 0x$c >> 12 & 1 )) -eq 1 ]'
expect "the home tunnel has NET_ADMIN (the check below works)" home exec -T gateway sh -c "$net_admin"
refuse "caddy has no NET_ADMIN, so cannot change the home firewall" home exec -T caddy sh -c "$net_admin"
refuse "the home stream proxy has no NET_ADMIN, so cannot change the home firewall" home exec -T stream sh -c "$net_admin"
refuse "the edge proxy has no NET_ADMIN, so cannot change the edge firewall" edge exec -T proxy sh -c "$net_admin"
# E2: the proxies drop every capability but the few they need, and cannot write
# to their own root file system. (Serving is checked throughout this script.)
inspect_is() { docker inspect -f "$2" "$1" | grep -qxF -- "$3"; }
for p in "home caddy" "home stream" "edge proxy"; do
	read -r side svc <<<"$p"
	cid=$("$side" ps -q "$svc")
	expect "$p drops all capabilities" inspect_is "$cid" '{{json .HostConfig.CapDrop}}' '["ALL"]'
	expect "$p has a read-only root file system" inspect_is "$cid" '{{.HostConfig.ReadonlyRootfs}}' true
	expect "$p cannot gain privileges" inspect_is "$cid" '{{json .HostConfig.SecurityOpt}}' '["no-new-privileges:true"]'
	expect "$p can write to its tmpfs (so the next check means it)" "$side" exec -T "$svc" sh -c 'echo x >/tmp/probe'
	refuse "$p cannot write to its root file system" "$side" exec -T "$svc" sh -c 'echo x >/etc/hearthgate-probe'
	expect "$p is running" inspect_is "$cid" '{{.State.Running}}' true
done
# Since H2 the tunnel's files are data (wg0.conf, firewall.rules, agent-ports)
# mounted read-only at /etc/hearthgate; the gateway's own watcher loads the
# default-deny firewall before the tunnel. There is no firewall.sh to run.
refuse "the home tunnel's configuration is read-only inside the gateway" home exec -T gateway sh -c 'echo x >> /etc/hearthgate/wg0.conf'
refuse "the home tunnel's firewall rules are read-only inside the gateway" home exec -T gateway sh -c 'echo x >> /etc/hearthgate/firewall.rules'
refuse "no firewall script is rendered for the home tunnel (the rules are data)" test -e "$WORK/generated/home/tunnel/firewall.sh"
expect "the rendered tunnel files are the data files only" sh -c "cd '$WORK/generated/home/tunnel' && ls | sort | tr '\\n' ' ' | grep -qx 'agent-ports firewall.rules wg0.conf '"
expect "the gateway's watcher loaded the default-deny firewall (INPUT and FORWARD DROP)" home exec -T gateway sh -c 'iptables -S INPUT | grep -q -- "-P INPUT DROP" && iptables -S FORWARD | grep -q -- "-P FORWARD DROP"'
expect "the gateway loaded the rendered rules (it has rules beyond the policies)" home exec -T gateway sh -c 'iptables -S | grep -q -- "^-A "'
# Runs the health check from docker-compose.yml: tunnel up, firewall default-deny.
gateway_healthy() { home exec -T gateway sh -c "$(docker inspect -f '{{index .Config.Healthcheck.Test 1}}' "$(home ps -q gateway)")"; }
expect "the home gateway is still healthy and default-deny afterwards" gateway_healthy

for side in home edge; do
	if [ "$side" = home ]; then fwd=$(home exec -T gateway cat /proc/sys/net/ipv4/ip_forward); else fwd=$(edge exec -T tunnel cat /proc/sys/net/ipv4/ip_forward); fi
	if [ "$(echo "$fwd" | tr -d '\r')" = 0 ]; then pass "$side namespace does not forward packets"; else fail "$side namespace does not forward packets"; fi
done

echo "== ctl status, check and apply, reaching the running edge over SSH"
# An SSH server that controls the edge stack started above: it has the edge's
# directory and this host's Docker. Its docker command names the compose
# project this test uses.
docker run -d --name e2e-edge-ssh -p "$EDGE_SSH_PORT:22" \
	-v /var/run/docker.sock:/var/run/docker.sock \
	-v "$WORK_MOUNT/generated/edge:/root/hearthgate:ro" -v "$WORK_MOUNT/edgekeys:/keys" "$DOCKER_CLI" sh -c '
	set -e
	apk add --no-cache openssh-server >/dev/null
	ssh-keygen -A >/dev/null
	ssh-keygen -q -t ed25519 -N "" -f /keys/id_ed25519
	mkdir -p /root/.ssh && cp /keys/id_ed25519.pub /root/.ssh/authorized_keys && chmod 700 /root/.ssh
	mv /usr/local/bin/docker /usr/local/bin/docker.real
	printf "#!/bin/sh\nCOMPOSE_PROJECT_NAME=hearthgate-e2e-edge exec /usr/local/bin/docker.real \"\$@\"\n" > /usr/local/bin/docker
	chmod +x /usr/local/bin/docker
	exec /usr/sbin/sshd -D -e' >/dev/null
for _ in $(seq 1 60); do
	docker exec e2e-edge-ssh sh -c 'test -x /usr/local/bin/docker.real && nc -z 127.0.0.1 22' >/dev/null 2>&1 && break
	sleep 1
done

status_out=$(ctl status 2>&1) && status_rc=0 || status_rc=$?
[ "$status_rc" = 0 ] && pass "ctl status succeeds while everything runs" || { fail "ctl status succeeds while everything runs"; echo "$status_out"; }
says "status sees both edge containers" "proxy container is running" "$status_out"
says "status compares the edge's files with home's" "the edge has the configuration generated at home" "$status_out"
says "status sees home connected" "tunnel: home is connected" "$status_out"
check_out=$(ctl check 2>&1) && check_rc=0 || check_rc=$?
if [ "$check_rc" = 0 ] && echo "$check_out" | grep -q 'app.e2e.test: certificate from'; then
	pass "ctl check passes and sees the certificate served from home"
else
	fail "ctl check passes and sees the certificate served from home"
	echo "$check_out"
fi
says "ctl check ends with a plain verdict" "All checks passed." "$check_out"
says "ctl check probes the home firewall from the edge" "home port 22 is closed to the edge" "$check_out"
says "ctl check finds the one open port" "edge reaches the home gateway on 443" "$check_out"
home stop caddy >/dev/null 2>&1
down_out=$(ctl check 2>&1) && down_rc=0 || down_rc=$?
home start caddy >/dev/null 2>&1
[ "$down_rc" != 0 ] && pass "ctl check fails while the gateway's TLS listener is down" || fail "ctl check fails while the gateway's TLS listener is down"
says "the failure says where to look" "no TLS answer came back from home" "$down_out"
says "and what to run" "docker compose logs caddy" "$down_out"
apply_unchanged() { apply_out=$(docker run --rm "${IMAGES[@]}" -v "$WORK_MOUNT:/work" --entrypoint ctl hearthgate:e2e apply </dev/null 2>&1); case $apply_out in *"Nothing to change"*) return 0 ;; esac; echo "$apply_out" | head -15 | cut -c1-200; return 1; }
expect "ctl apply reports nothing to change" apply_unchanged

echo "== ctl edge: stop, inspect and restart the running edge"
expect "edge logs shows the proxy's log" ctl edge logs -tail 5 proxy
down_out=$(ctl edge down -yes 2>&1) && down_rc=0 || down_rc=$?
[ "$down_rc" = 0 ] && pass "edge down stops the edge" || { fail "edge down stops the edge"; echo "$down_out"; }
says "edge down says how to bring it back" "docker compose run --rm ctl edge up" "$down_out"
refuse "the published app is offline while the edge is down" fetch
stopped_out=$(ctl edge status 2>&1) && stopped_rc=0 || stopped_rc=$?
[ "$stopped_rc" != 0 ] && pass "edge status fails while the edge is down" || fail "edge status fails while the edge is down"
says "status names the stopped containers" "tunnel container is not running" "$stopped_out"
expect "edge restart starts it again" ctl edge restart
body=""
for _ in $(seq 1 45); do
	body=$(fetch || true)
	echo "$body" | grep -q '^Hostname:' && break
	sleep 2
done
if echo "$body" | grep -q '^Hostname:'; then
	pass "the published app answers again after the restart"
else
	fail "the published app answers again after the restart"
	echo "--- tunnel logs"; edge logs --tail 20 tunnel || true
	echo "--- proxy logs"; edge logs --tail 20 proxy || true
fi

echo "== A change at home reaches the running gateway"
sed -i '/^  app.e2e.test: e2e-app:80$/a\  second.e2e.test: e2e-app:80' "$WORK/hearthgate.yml"
apply_out=$(ctl apply -yes 2>&1) && apply_rc=0 || apply_rc=$?
[ "$apply_rc" = 0 ] && pass "ctl apply accepts a second hostname" || { fail "ctl apply accepts a second hostname"; echo "$apply_out"; }
if echo "$apply_out" | grep -q "Connecting to"; then fail "a home-only change leaves the edge alone"; else pass "a home-only change leaves the edge alone"; fi
home up -d gateway caddy stream
fetch2() { curl -sk --max-time 10 --resolve "second.e2e.test:$HTTPS_PORT:127.0.0.1" "https://second.e2e.test:$HTTPS_PORT/"; }
body=""
for _ in $(seq 1 45); do
	body=$(fetch2 || true)
	echo "$body" | grep -q '^Hostname:' && break
	sleep 2
done
if echo "$body" | grep -q '^Hostname:'; then
	pass "the new hostname is served after docker compose up -d"
else
	fail "the new hostname is served after docker compose up -d"
	echo "--- gateway logs"; home logs --tail 20 gateway || true
	echo "--- caddy logs"; home logs --tail 20 caddy || true
fi
expect "the first hostname still answers" sh -c "curl -sk --max-time 10 --resolve 'app.e2e.test:$HTTPS_PORT:127.0.0.1' 'https://app.e2e.test:$HTTPS_PORT/' | grep -q '^Hostname:'"


echo "== The web UI: setup code, claim, sign-in, and what it must not do"
WEB_PORT=${HEARTHGATE_WEB_PORT:-18484}
export HEARTHGATE_WEB_PORT=$WEB_PORT
UI="https://localhost:$WEB_PORT"
JAR="$(hostpath "$WORK")/ui.jar"   # Z3: native curl needs a Windows path; with the /c/... form no cookie was ever saved, so every "signed-in" request was anonymous
# The UI refuses to run as root, so the project must belong to someone else.
docker run --rm -v "$WORK_MOUNT:/w" "$ALPINE" chown 1000:1000 /w
home up -d >/dev/null 2>&1 || true
ui_logs=""
for _ in $(seq 1 30); do
	ui_logs=$(home logs hearthgate 2>&1 || true)
	echo "$ui_logs" | grep -q 'Setup code:' && break
	sleep 2
done
code=$(echo "$ui_logs" | sed -n 's/.*Setup code: *//p' | tail -1 | tr -d '\r ')
pin=$(echo "$ui_logs" | sed -n 's/.*curl --pinnedpubkey): *//p' | tail -1 | tr -d '\r ')
says "the UI prints its certificate pin and a setup code" "Setup code:" "$ui_logs"
expect "the stack still comes up with the UI service (gateway healthy)" gateway_healthy
pin_out=$(curl -s --max-time 10 --pinnedpubkey "$pin" -k -o /dev/null -w "%{http_code}" "$UI/login" 2>&1 || true)
if [ -n "$pin" ] && [ "$pin_out" != 000 ] && [ "${pin_out%% *}" != 000 ]; then pass "the UI answers over HTTPS pinned to the printed key"; else fail "the UI answers over HTTPS pinned to the printed key ($pin_out)"; fi
uc() { curl -sk --max-time 10 -c "$JAR" -b "$JAR" "$@"; }
code_of() { uc -o /dev/null -w "%{http_code}" "$@" || true; }
tok() {
	local out; out=$(uc -D - "$UI$1" | tr '\r\n' '  ' || true)
	if grep -qE 'HTTP/[0-9.]+ 30[0-9]' <<<"$out"; then echo "tok $1: redirected instead of a form; $(grep -oE 'HTTP/[0-9.]+ [0-9]+|[Ll]ocation: [^ ]*' <<<"$out" | tr '\n' ' ')" >&2; fi
	{ grep -o '<input[^>]*name="csrf"[^>]*>' <<<"$out" | head -1 | sed -n 's/.*value="\([^"]*\)".*/\1/p'; } || true
}
is() { [ "$1" = "$2" ]; }
unauth=$(code_of "$UI/")
if is "$unauth" 303; then pass "an unauthenticated request is redirected, not served"; else fail "an unauthenticated request is redirected, not served (got $unauth)"; fi
refuse "an unauthenticated request gets no dashboard content" sh -c "curl -sk '$UI/' | grep -qi 'edge'"
t=$(tok /claim)
PW='e2e-correct-horse-battery-staple'
claim() { code_of -X POST "$UI/claim" "$@" --data-urlencode "csrf=$t" --data-urlencode "password=$PW" --data-urlencode "confirm=$PW"; }
if is "$(claim -H "Origin: https://evil.example" --data-urlencode "code=$code")" 403; then pass "a claim with another site's Origin is refused"; else fail "a claim with another site's Origin is refused"; fi
if is "$(claim --data-urlencode "code=$code")" 403; then pass "a claim with no Origin is refused"; else fail "a claim with no Origin is refused"; fi
if is "$(claim -H "Origin: $UI" --data-urlencode "code=000000-wrong")" 403; then pass "a wrong setup code is refused"; else fail "a wrong setup code is refused"; fi
claim_rc=$(claim -H "Origin: $UI" --data-urlencode "code=$code")
if is "$claim_rc" 303; then pass "the setup code claims the UI and sets the password"; else fail "the setup code claims the UI and sets the password (got $claim_rc)"; fi
claim_loc=$(curl -sk --max-time 10 -s -D - -o /dev/null "$UI/claim" || true)   # Z3: anonymous; a signed-in browser is sent to / instead
if echo "$claim_loc" | grep -qi "^location: /login"; then pass "the claim page closes once claimed (single-use code)"; else fail "the claim page closes once claimed (single-use code)"; fi
rm -f "$JAR"; t=$(tok /login)
signin() { code_of -X POST "$UI/login" "$@" --data-urlencode "csrf=$t"; }
if is "$(signin -H "Origin: $UI" --data-urlencode "password=wrong-password-123")" 403; then pass "a wrong password is refused"; else fail "a wrong password is refused"; fi
if is "$(signin -H "Origin: https://evil.example" --data-urlencode "password=$PW")" 403; then pass "sign-in with another site's Origin is refused"; else fail "sign-in with another site's Origin is refused"; fi
if is "$(signin -H "Origin: $UI" --data-urlencode "password=$PW")" 303; then pass "sign-in with the new password works"; else fail "sign-in with the new password works"; fi
home_loc=$(uc -o /dev/null -w "%{http_code} %{redirect_url}" "$UI/" || true)
if echo "$home_loc" | grep -qE "/(login|claim)"; then fail "a signed-in request reaches the dashboard ($home_loc)"; else pass "a signed-in request reaches the dashboard ($home_loc)"; fi
rc=$(code_of -X POST "$UI/logout" -H "Origin: https://evil.example"); if is "$rc" 403 || is "$rc" 303; then pass "a signed-in POST from another Origin is refused"; else fail "a signed-in POST from another Origin is refused (got $rc)"; fi
rc=$(code_of -X POST "$UI/logout" -H "Origin: $UI"); if is "$rc" 403 || is "$rc" 303; then pass "a signed-in POST without the CSRF token is refused"; else fail "a signed-in POST without the CSRF token is refused (got $rc)"; fi
home_loc=$(uc -o /dev/null -w "%{http_code} %{redirect_url}" "$UI/" || true)
if echo "$home_loc" | grep -qE "/(login|claim)"; then fail "refused POSTs do not end the session ($home_loc)"; else pass "refused POSTs do not end the session"; fi
# Z3: monitoring (signed in, before the must-nots).
echo "== Monitoring: status file, tunnel state, access log without client data, Activity"
ui_log=$(home logs hearthgate 2>&1 || true)
if grep -qF "Hearthgate web UI" <<<"$ui_log" && grep -qF "(test timing)" <<<"$ui_log"; then pass "the e2e UI reports test timing in its log line"; else fail "the e2e UI reports test timing in its log line"; fi
sf=""
for _ in $(seq 1 45); do
	sf=$(docker run --rm -v hearthgate-e2e_gateway-status:/s:ro "$ALPINE" sh -c 'cat /s/status 2>/dev/null' || true)
	[ -n "$sf" ] && break
	sleep 2
done
if [ -n "$sf" ]; then pass "the gateway writes its status file"; else fail "the gateway writes its status file"; fi
if echo "$sf" | grep -qi "PRIVATE KEY"; then fail "the status file holds no private key"; else pass "the status file holds no private key"; fi
# The map draws a working tunnel as an ok link with its handshake age, and names no broken tunnel.
tunnel_up() { grep -q 'class="link s-ok' <<<"$1" && grep -q "handshake" <<<"$1" && ! grep -qi "tunnel down" <<<"$1"; }  # here-strings: a pipe into grep -q dies of SIGPIPE under pipefail on a big page
dash=""
for _ in $(seq 1 45); do
	dash=$(uc "$UI/" | tr '\n' ' ' || true)
	tunnel_up "$dash" && break
	sleep 2
done
if tunnel_up "$dash"; then pass "the dashboard shows the tunnel as up"; else fail "the dashboard shows the tunnel as up"; fi
# Traffic counts: turn monitoring.traffic on and make requests through the edge.
printf '\nmonitoring:\n  traffic: true\n' >> "$WORK/hearthgate.yml"
ctl apply -yes >/dev/null 2>&1 || true
home up -d gateway caddy stream hearthgate >/dev/null 2>&1 || true
alog() { docker run --rm -v hearthgate-e2e_caddy-logs:/l:ro "$ALPINE" sh -c 'cat /l/access.log 2>/dev/null' || true; }
for _ in $(seq 1 45); do fetch >/dev/null 2>&1 || true; alog | grep -q . && break; sleep 2; done
log=$(alog)
if [ -n "$log" ]; then pass "a request through the edge appears in the access log"; else fail "a request through the edge appears in the access log"; fi
if echo "$log" | grep -qiE 'remote_ip|client_ip|remote_addr|"uri"|"headers"|"tls"|User-Agent'; then fail "the access log holds no client address, URI, headers or TLS fields"; else pass "the access log holds no client address, URI, headers or TLS fields"; fi
if echo "$log" | grep -q "Hearthgate-probe"; then fail "the probe's requests are not logged"; else pass "the probe's requests are not logged"; fi
# Activity: take a hostname down and bring it back.
# The probe must see it down before it comes back, so wait (bounded) for the event first.
docker stop e2e-app >/dev/null 2>&1 || true
act=""
for _ in $(seq 1 90); do
	act=$(uc "$UI/activity" | tr '\n' ' ' || true)
	grep -qE '(app|second)\.e2e\.test is unreachable' <<<"$act" && break
	sleep 2
done
docker start e2e-app >/dev/null 2>&1 || true
if grep -qE '(app|second)\.e2e\.test is unreachable' <<<"$act"; then pass "Activity lists the hostname going down"; else fail "Activity lists the hostname going down"; fi
# Must-nots.
refuse "the edge cannot reach the UI port" edge exec -T tunnel nc -z -w 3 "$HOME_IP" 8484
ui_id=$(home ps -q hearthgate)
ui_exec() { docker exec "$ui_id" "$@"; }
refuse "the UI cannot write docker-compose.yml" ui_exec sh -c 'echo x >> /work/docker-compose.yml'
refuse "the UI cannot write .env" ui_exec sh -c 'echo x >> /work/.env'
refuse "the UI cannot add a compose file beside docker-compose.yml" ui_exec sh -c 'echo x > /work/docker-compose.override.yml.new'
refuse "the UI container has no docker socket" ui_exec test -e /var/run/docker.sock
expect "the project is mounted read-only into the UI" sh -c "docker inspect -f '{{range .Mounts}}{{if eq .Destination \"/work\"}}{{.RW}}{{end}}{{end}}' $ui_id | grep -qx false"
refuse "the UI has no NET_ADMIN" ui_exec sh -c "$net_admin"
expect "the UI runs with a read-only root filesystem" sh -c "docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' $ui_id | grep -qx true"
# Z5: the UI's container is on neither hearthgate-dmz nor hearthgate-mgmt. A throwaway container shares its network
# namespace (the image may have no nc); the control proves the probe itself works from there.
ui_nc() { docker run --rm --network "container:$ui_id" "$ALPINE" nc -z -w 3 "$@"; }
app_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "hearthgate-dmz").IPAddress}}' e2e-app 2>/dev/null || true)
expect "the control: the UI's namespace can reach its own port" ui_nc 127.0.0.1 8484
if [ -n "$app_ip" ]; then refuse "the UI's container cannot reach an app on hearthgate-dmz" ui_nc "$app_ip" 80; else fail "found e2e-app's address on hearthgate-dmz"; fi
refuse "the UI's container cannot reach the host's address on hearthgate-mgmt" ui_nc "$MGMT_IP" "$AGENT_PORT"
refuse "the UI's container cannot reach the gateway's agent listener on hearthgate-mgmt" ui_nc "$MGMT_IP" 443

# Z5: entry points of the image.
docker rm -f e2e-noargs >/dev/null 2>&1 || true
docker run -d --name e2e-noargs hearthgate:e2e >/dev/null 2>&1 || true
sleep 6
noargs_out=$(docker logs e2e-noargs 2>&1 || true)
docker rm -f e2e-noargs >/dev/null 2>&1 || true
if grep -qE '^web: |Hearthgate web UI' <<<"$noargs_out"; then pass "the image with no arguments runs the web UI binary"; else fail "the image with no arguments runs the web UI binary"; echo "$noargs_out"; fi
guard_out=$(docker run --rm hearthgate:e2e apply 2>&1 || true)
says "apply without --entrypoint ctl prints the guard hint" "This image starts the Hearthgate web UI by default" "$guard_out"
says "the guard hint names --entrypoint ctl" "--entrypoint ctl" "$guard_out"

# Z5: with SSH off (no edge.ssh in the UI's view), the UI opens no SSH connection to the throwaway servers.
ssh_count() { { docker logs e2e-sshd 2>&1; docker logs e2e-edge-ssh 2>&1; } | grep -cE 'Accepted |Connection from ' || true; }
ssh_before=$(ssh_count)
sleep 35   # longer than one scaled default edge-poll cadence (5 min / T = 30 s)
ssh_after=$(ssh_count)
if [ "$ssh_before" = "$ssh_after" ]; then pass "the UI opens no SSH connection while SSH is off"; else fail "the UI opens no SSH connection while SSH is off ($ssh_before -> $ssh_after)"; fi

# Z5: the dmz warning. Where the host answers on hearthgate-dmz at the UI's port, the gateway must warn; where this
# Docker host doesn't expose it, there is nothing to warn about, so skip. (No DOCKER-USER rule is added: the Docker host
# is not ours to change, so the silent-with-the-rule half is covered by unit tests only.)
if docker run --rm --network hearthgate-dmz "$ALPINE" nc -z -w 3 "$DMZ_IP" "$WEB_PORT" >/dev/null 2>&1; then
	dmz_warn=""
	for _ in $(seq 1 30); do
		dmz_warn=$(home logs gateway 2>&1 || true)
		grep -qF "WARNING: the web UI's port answers at" <<<"$dmz_warn" && break
		sleep 2
	done
	says "the gateway warns that the web UI's port answers on hearthgate-dmz" "WARNING: the web UI's port answers at" "$dmz_warn"
else
	echo "  skip  the dmz warning: the web UI's port is not reachable on hearthgate-dmz on this Docker host"
fi

# Z5: plan B. Stop the edge's tunnel: the map shows the tunnel down and Activity records it; start it: it recovers.
tun_id=$(edge ps -q tunnel 2>/dev/null || true)
if [ -n "$tun_id" ]; then
	docker stop "$tun_id" >/dev/null 2>&1 || true
	dash=""; act=""
	for _ in $(seq 1 90); do
		dash=$(uc "$UI/" | tr '\n' ' ' || true)
		tunnel_up "$dash" || break
		sleep 2
	done
	if tunnel_up "$dash"; then fail "the dashboard shows the tunnel down once the edge's tunnel stops"; else pass "the dashboard shows the tunnel down once the edge's tunnel stops"; fi
	for _ in $(seq 1 30); do
		act=$(uc "$UI/activity" | tr '\n' ' ' || true)
		grep -q "The tunnel is down" <<<"$act" && break
		sleep 2
	done
	if grep -q "The tunnel is down" <<<"$act"; then pass "Activity records the tunnel going down"; else fail "Activity records the tunnel going down"; fi
	docker start "$tun_id" >/dev/null 2>&1 || true
	dash=""
	for _ in $(seq 1 90); do
		dash=$(uc "$UI/" | tr '\n' ' ' || true)
		tunnel_up "$dash" && break
		sleep 2
	done
	if tunnel_up "$dash"; then pass "the dashboard shows the tunnel up again once it restarts"; else fail "the dashboard shows the tunnel up again once it restarts"; fi
	# The proxy shares the tunnel container's network namespace; its watchdog exits when that namespace is gone, so the
	# restart policy re-joins the tunnel's new one. Nothing here restarts it: the public path must come back by itself.
	back=0
	for _ in $(seq 1 30); do fetch | grep -q '^Hostname:' && { back=1; break; }; sleep 2; done
	if [ "$back" = 1 ]; then pass "the public path recovers by itself after the tunnel restarts (the proxy re-joins its namespace)"; else
		fail "the public path recovers by itself after the tunnel restarts (the proxy re-joins its namespace)"
		pid=$(edge ps -aq proxy 2>/dev/null | head -1); docker inspect -f 'proxy RestartCount={{.RestartCount}} state={{json .State}}' "$pid" 2>&1 | cut -c1-500 || true
		docker logs --tail 8 "$pid" 2>&1 | cut -c1-200 || true
		docker logs --tail 5 "$(edge ps -aq tunnel | head -1)" 2>&1 | cut -c1-200 || true
	fi
else
	fail "found the edge's tunnel container"
fi

# Z6a: the web UI over SSH. Part 1 uses the main project's UI (its edge.ssh is root@host.docker.internal, its host key
# already trusted by ctl's earlier calls); part 2 runs the wizard in a fresh project with its own UI container.
echo "== The web UI over SSH: deploy key, edge polls, recovery, a hostile log line"
ui_post() { local page=$1 path=$2; shift 2; local tk; tk=$(tok "$page"); code_of -X POST "$UI$path" -H "Origin: $UI" --data-urlencode "csrf=$tk" "$@"; }
page_text() { uc "$UI$1" | tr '\n' ' ' | sed 's/<[^>]*>/ /g' | tr -s ' ' || true; }
ui_pub=$(docker exec -u 1000 "$ui_id" sh -c 'cat /var/lib/hearthgate-web/id_ed25519.pub 2>/dev/null' | tr -d '\r' || true)
if [ -z "$ui_pub" ]; then
	ui_post /edge /edge/ssh/setup >/dev/null
	ui_pub=$(docker exec -u 1000 "$ui_id" sh -c 'cat /var/lib/hearthgate-web/id_ed25519.pub' | tr -d '\r' || true)
fi
if grep -q '^ssh-ed25519 ' <<<"$ui_pub"; then pass "the UI made its own SSH deploy key"; else fail "the UI made its own SSH deploy key"; fi
ui_fp=$(docker exec -i e2e-edge-ssh ssh-keygen -lf /dev/stdin <<<"$ui_pub" | awk '{print $2}' || true)
docker exec -i e2e-edge-ssh sh -c 'cat >> /root/.ssh/authorized_keys' <<<"$ui_pub"   # what the user does by hand
ui_accepted() { { docker logs e2e-edge-ssh 2>&1 | grep -c "Accepted publickey for root.*$ui_fp"; } || true; }
ask_edge() { ui_post /edge /edge/status >/dev/null; }
edge_answer() { page_text /edge | grep -o "The edge’s answer.\{0,160\}" || true; }
# ask_until <text> <tries>: ask the edge every 5 s until its answer says text.
ask_until() {
	local i a=""
	for i in $(seq 1 "$2"); do ask_edge; sleep 5; a=$(edge_answer); grep -qF -- "$1" <<<"$a" && return 0; done
	echo "$a"; return 1
}
if ask_until "tunnel container is running" 12; then pass "the UI asks the edge over SSH with its deploy key (no ctl)"; else fail "the UI asks the edge over SSH with its deploy key (no ctl)"; fi
if [ "$(ui_accepted)" -ge 1 ]; then pass "the edge's sshd logged the UI's key being accepted"; else fail "the edge's sshd logged the UI's key being accepted"; fi

# Plan B: the edge polls share one multiplexed connection. Poll every minute and watch for two or more polls.
ui_post /settings/monitoring /settings/monitoring/save --data-urlencode probe=1m --data-urlencode edge=1m --data-urlencode history=30 >/dev/null
sleep 5
acc0=$(ui_accepted)
sleep 20   # three or more polls at the scaled 1 min cadence (6 s)
acc1=$(ui_accepted)
poll_age=$(page_text /edge | grep -oE "Polled over SSH · ([0-9]+ s ago|just now)" || true)   # the page says "just now" under 5 s
age_s=$(sed -n 's/.*· \([0-9]*\) s ago/\1/p' <<<"$poll_age")
case $poll_age in *"just now") age_s=0 ;; esac
if [ -n "$age_s" ] && [ "$age_s" -lt $((60 / T + 6)) ]; then pass "the edge is polled every minute ($poll_age)"; else fail "the edge is polled every minute ($poll_age)"; fi
if [ "$acc0" -ge 1 ] && [ "$((acc1 - acc0))" -le 1 ]; then pass "two or more polls reuse one SSH connection (Accepted publickey: $acc0 -> $acc1)"; else fail "two or more polls reuse one SSH connection (Accepted publickey: $acc0 -> $acc1)"; fi
mux=$(docker exec "$ui_id" ps -o args 2>/dev/null | grep -c '\[mux\]' || true)
if [ "$mux" = 1 ]; then pass "exactly one SSH master connection in the UI container"; else fail "exactly one SSH master connection in the UI container ($mux)"; fi

# Recovery: freeze the edge's sshd; the next ask fails; unfreeze it; the edge answers again within 40 s.
docker pause e2e-edge-ssh >/dev/null
ask_edge
bad=""
for _ in $(seq 1 20); do bad=$(edge_answer); grep -qF "could not ask the edge" <<<"$bad" && break; sleep 5; done
if grep -qF "could not ask the edge" <<<"$bad"; then pass "an ask fails while the edge's sshd is unreachable"; else fail "an ask fails while the edge's sshd is unreachable"; echo "$bad"; fi
docker unpause e2e-edge-ssh >/dev/null
t0=$SECONDS
if ask_until "tunnel container is running" 8 && [ $((SECONDS - t0)) -le 45 ]; then pass "the next ask succeeds within 40 s of sshd coming back"; else fail "the next ask succeeds within 40 s of sshd coming back"; fi
defunct=$(docker exec "$ui_id" ps -o stat,args 2>/dev/null | grep -c 'defunct\|^Z' || true)
if [ "$defunct" = 0 ]; then pass "no <defunct> ssh processes in the UI container"; else fail "no <defunct> ssh processes in the UI container ($defunct)"; fi

# A hostile line in the proxy's log renders inert on /edge after the logs action.
docker exec "$(edge ps -q proxy)" sh -c "printf '<script>alert(1)</script> \\033[31mRED\\033[0m\\n' > /proc/1/fd/1"
ui_post /edge /edge/logs --data-urlencode service=proxy >/dev/null
edge_html=""
for _ in $(seq 1 20); do edge_html=$(uc "$UI/edge" || true); grep -qF "alert(1)" <<<"$edge_html" && break; sleep 3; done
if grep -qF "alert(1)" <<<"$edge_html"; then pass "the hostile log line reached the Edge page"; else fail "the hostile log line reached the Edge page"; fi
if grep -qF '<script>alert(1)' <<<"$edge_html"; then fail "the raw <script> from the edge log is absent"; else pass "the raw <script> from the edge log is absent"; fi
if grep -qF '&lt;script&gt;alert(1)&lt;/script&gt;' <<<"$edge_html"; then pass "the escaped form of the hostile line is present"; else fail "the escaped form of the hostile line is present"; fi
if ! grep -qF "alert(1)" <<<"$edge_html" || grep -q $'\033' <<<"$edge_html"; then fail "the ANSI escape from the edge log is stripped"; else pass "the ANSI escape from the edge log is stripped"; fi

# The wizard's SSH path, in a fresh project with its own UI container (the main project already has a config). The probe
# and gateway samples behind its checklist come from the main stack (its gateway-status volume, its edge on
# host.docker.internal); the "VPS" it installs to is a throwaway sshd with the stand-in docker command.
W2="$WORK/wiz2"; W2_PORT=18485; UI0=$UI; JAR0=$JAR
W2_EDGE_HTTPS=18499   # nothing answers here, so the main stack live edge cannot finish this wizard checklist
mkdir -p "$W2/generated" "$W2/keys"
cp "$ROOT/docker-compose.yml" "$W2/"
sed -i "s|ghcr.io/[^ ]*|hearthgate:e2e|" "$W2/docker-compose.yml"
cat > "$W2/keys/docker-stub" <<'STUB'
#!/bin/sh
case "$*" in
	"version --format"*) echo 29.0.0 ;;
	"compose version --short") echo 2.40.0 ;;
	"compose ps"*) ;;
	*) echo "$@" | tee -a /tmp/docker-calls ;;
esac
STUB
docker run --rm -v "$(hostpath "$W2"):/w" "$ALPINE" chown -R 1000:1000 /w
docker run -d --name e2e-wiz-edge -p 12225:22 -v "$(hostpath "$W2/keys"):/keys" "$ALPINE" sh -c '
	set -e
	apk add --no-cache openssh-server >/dev/null
	ssh-keygen -A >/dev/null
	adduser -D tester && echo "tester:$(head -c 18 /dev/urandom | base64)" | chpasswd 2>/dev/null
	mkdir -p /home/tester/.ssh && chown tester /home/tester/.ssh && chmod 700 /home/tester/.ssh
	cp /keys/docker-stub /usr/local/bin/docker && chmod +x /usr/local/bin/docker
	exec /usr/sbin/sshd -D -e' >/dev/null
docker run -d --name e2e-wiz-ui --init --read-only --tmpfs /tmp --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
	--security-opt no-new-privileges:true --add-host host.docker.internal:host-gateway -p "$W2_PORT:8484" \
	-e "HEARTHGATE_WIREGUARD_IMAGE=$WIREGUARD" -e "HEARTHGATE_NGINX_IMAGE=$NGINX" \
	-v "$(hostpath "$W2"):/work:ro" -v "$(hostpath "$W2/generated"):/work/generated" -v e2e-wiz-data:/var/lib/hearthgate-web \
	-v hearthgate-e2e_gateway-status:/run/hearthgate:ro hearthgate:e2e >/dev/null
UI="https://localhost:$W2_PORT"; JAR="$(hostpath "$WORK")/ui2.jar"; rm -f "$JAR"
w_logs=""
for _ in $(seq 1 30); do w_logs=$(docker logs e2e-wiz-ui 2>&1 || true); grep -q 'Setup code:' <<<"$w_logs" && break; sleep 2; done
w_code=$(sed -n 's/.*Setup code: *//p' <<<"$w_logs" | tail -1 | tr -d '\r ')
t=$(tok /claim)
claim_rc=$(code_of -X POST "$UI/claim" -H "Origin: $UI" --data-urlencode "csrf=$t" --data-urlencode "password=$PW" --data-urlencode "confirm=$PW" --data-urlencode "code=$w_code")
rm -f "$JAR"; t=$(tok /login)
code_of -X POST "$UI/login" -H "Origin: $UI" --data-urlencode "csrf=$t" --data-urlencode "password=$PW" >/dev/null
if is "$claim_rc" 303; then pass "the fresh project's UI is claimed"; else fail "the fresh project's UI is claimed ($claim_rc)"; fi
home_loc=$(uc "$UI/setup" | tr '\n' ' ' || true)
if grep -q "Where is your VPS" <<<"$home_loc"; then pass "with no hearthgate.yml the setup wizard opens"; else fail "with no hearthgate.yml the setup wizard opens"; fi
wiz_save() { ui_post "/setup?step=$1" /setup/save --data-urlencode "step=$1" --data-urlencode "go=next" "${@:2}"; }
rc1=$(wiz_save vps --data-urlencode addr=host.docker.internal --data-urlencode wg-port=$WG_PORT --data-urlencode https-port=$W2_EDGE_HTTPS --data-urlencode http-port=$HTTP_PORT)
rc2=$(wiz_save hostname --data-urlencode host=app.e2e.test --data-urlencode target=e2e-app:80)
rc3=$(wiz_save certificates --data-urlencode ca=internal --data-urlencode email=)
if is "$rc1$rc2$rc3" 303303303; then pass "the wizard takes the VPS, hostname and certificate steps"; else fail "the wizard takes the VPS, hostname and certificate steps ($rc1 $rc2 $rc3)"; fi
ui_post "/setup?step=review" /setup/generate --data-urlencode step=review --data-urlencode traffic=1 >/dev/null
wz=""
for _ in $(seq 1 45); do wz=$(uc "$UI/setup?step=install&how=ssh" || true); grep -q 'action="/setup/ssh/key"' <<<"$wz" && break; sleep 2; done
if grep -q 'action="/setup/ssh/key"' <<<"$wz"; then pass "Generate finishes and the install step offers SSH"; else fail "Generate finishes and the install step offers SSH"; fi
expect "Generate wrote the project's hearthgate.yml" test -s "$W2/generated/hearthgate.yml"
wpage="/setup?step=install&how=ssh"
# The key is made by the UI on request: ask, then wait for the public half to exist (asking again every 10 s).
w_pub=""
for i in $(seq 1 30); do
	[ $((i % 5)) = 1 ] && { key_rc=$(ui_post "$wpage" /setup/ssh/key); [ "$key_rc" = 403 ] && { uc "$UI$wpage" | tr "
" " " | sed "s/<[^>]*>/ /g" | tr -s " " | cut -c1-300 >&2; echo "UI=$UI" >&2; }; }
	w_pub=$(docker exec -u 1000 e2e-wiz-ui sh -c 'cat /var/lib/hearthgate-web/id_ed25519.pub 2>/dev/null' | tr -d '\r' || true)
	[ -n "$w_pub" ] && break
	sleep 2
done
[ -n "$w_pub" ] || echo "no wizard key after 60 s (last POST /setup/ssh/key: ${key_rc:-none}); $(page_text "$wpage" | grep -oE 'SSH key.{0,200}' | head -1)" >&2
docker exec -i e2e-wiz-edge sh -c 'cat >> /home/tester/.ssh/authorized_keys && chown tester /home/tester/.ssh/authorized_keys && chmod 600 /home/tester/.ssh/authorized_keys' <<<"$w_pub"
hash=$(uc "$UI$wpage" | tr '\n' ' ' | grep -o '<input[^>]*name="config-hash"[^>]*>' | head -1 | sed -n 's/.*value="\([^"]*\)".*/\1/p' || true)
ui_post "$wpage" /setup/ssh/test --data-urlencode user=tester --data-urlencode ssh-port=12225 --data-urlencode "config-hash=$hash" >/dev/null
for _ in $(seq 1 30); do wz=$(uc "$UI$wpage&user=tester" || true); grep -qE "It matches: trust it|didn’t pass" <<<"$wz" && break; sleep 2; done
if grep -q "It matches: trust it" <<<"$wz"; then
	pass "the wizard's connection test reaches the host-key prompt"
	test_tok=$(tr '\n' ' ' <<<"$wz" | grep -o '<input[^>]*name="test"[^>]*>' | head -1 | sed -n 's/.*value="\([^"]*\)".*/\1/p' || true)
	ui_post "$wpage" /setup/ssh/trust --data-urlencode "test=$test_tok" >/dev/null
	ui_post "$wpage" /setup/ssh/deploy >/dev/null
	wz=""
	for _ in $(seq 1 120); do wz=$(uc "$UI$wpage" | tr '\n' ' ' || true); grep -qi "home has not connected" <<<"$wz" && break; sleep 2; done
	# The "VPS" runs a stand-in docker command, so no edge answers on the HTTPS port and no tunnel handshake ever arrives:
	# the install step ends after its 3 minute tunnel wait with "home has not connected" and the checklist keeps watching.
	if grep -qi "home has not connected" <<<"$wz"; then pass "the deploy from the UI waits 3 minutes for a handshake, then the install step says home has not connected"; else fail "the deploy from the UI waits for a handshake, then the install step says home has not connected"; fi
	grep -q "home has not connected" <<<"$wz" || grep -o '<span class="cs">[^<]*</span>' <<<"$wz" | head -5 >&2
	if grep -q "Watching for the edge" <<<"$wz" && ! grep -q "The edge is up" <<<"$wz"; then pass "with no real edge behind the stand-in the checklist keeps watching and does not claim Done"; else fail "with no real edge behind the stand-in the checklist keeps watching and does not claim Done"; fi
	expect "the deploy copied the bundle to the VPS and started the stack" docker exec -u tester e2e-wiz-edge sh -c 'cd ~/hearthgate && test -f tunnel/wg0.conf && grep -qx "compose up -d --remove-orphans" /tmp/docker-calls'
else
	fail "the wizard's SSH test reaches the host-key prompt, so trusting, deploying and the checklist can run"
	{ sed 's/<[^>]*>/ /g' <<<"$wz" | tr -s ' 
' ' ' | grep -oE 'Testing the connection.{0,300}|Not connected.{0,300}|didn’t pass.{0,300}' | head -3; } >&2 || true
	docker logs --tail 5 e2e-wiz-edge >&2 2>&1 || true
fi
UI=$UI0; JAR=$JAR0
# Z6b part 1: the manual path in the wizard's UI (it still sits on the install step after the SSH deploy).
echo "== The wizard's manual install path"
if grep -qi "home has not connected" <<<"${wz:-}"; then
	UI="https://localhost:$W2_PORT"; JAR="$(hostpath "$WORK")/ui2.jar"
	wacc() { { docker logs e2e-wiz-edge 2>&1 | grep -c "Accepted\|Connection from"; } || true; }
	wacc0=$(wacc)
	ui_post "$wpage" /setup/watch --data-urlencode how=manual >/dev/null
	mz=$(uc "$UI/setup?step=install&how=manual" | tr '\n' ' ' || true)
	if grep -q 'href="/edge/bundle"' <<<"$mz"; then pass "the manual install step offers the bundle download"; else fail "the manual install step offers the bundle download"; fi
	BUNDLE="$WORK/ui-bundle.tar.gz"
	uc -o "$(hostpath "$BUNDLE")" "$UI/edge/bundle" || true
	if [ -s "$BUNDLE" ] && tar -tzf "$BUNDLE" 2>/dev/null | grep -q 'wg0.conf'; then pass "the bundle downloads from the wizard and holds the edge files"; else fail "the bundle downloads from the wizard and holds the edge files"; fi
	sleep 3
	wacc1=$(wacc)
	if [ "$wacc0" = "$wacc1" ]; then pass "the manual path and the download opened no SSH connection ($wacc0 -> $wacc1)"; else fail "the manual path and the download opened no SSH connection ($wacc0 -> $wacc1)"; fi
	docker cp "$(hostpath "$BUNDLE")" e2e-wiz-edge:/tmp/hearthgate-edge.tar.gz
	expect "the bundle installs by hand on the VPS" docker exec -u tester e2e-wiz-edge sh -c 'mkdir -p ~/manual && tar -xzf /tmp/hearthgate-edge.tar.gz -C ~/manual && find ~/manual -name wg0.conf | grep -q .'
	sleep "$(ew 15)"
	mz=$(uc "$UI/setup?step=install&how=manual" | tr '\n' ' ' || true)
	# The stand-in VPS runs no edge, so the watch cannot see a handshake: all that is observable is that it keeps watching.
	if grep -q "Watching for the edge" <<<"$mz" && ! grep -q "The edge is up" <<<"$mz"; then pass "after the hand install the checklist keeps watching and claims nothing (no real edge behind the stand-in)"; else fail "after the hand install the checklist keeps watching and claims nothing"; fi
	if [ "$(wacc)" = "$wacc0" ]; then pass "the watch after the hand install opened no SSH connection either"; else fail "the watch after the hand install opened no SSH connection either"; fi
else
	echo "skipped: the SSH deploy did not leave the wizard on the install step"
fi
UI=$UI0; JAR=$JAR0

# Z6b part 2: live changes from the UI on the main stack.
echo "== Live changes from the UI: a hostname and an agent, Apply, home reloads"
NEW_AGENT_PORT=19191
# The main UI's edge.ssh points at the e2e-edge-ssh stand-in, whose docker is the live edge stack: an Apply would push
# there and recreate the live tunnel from a directory without wg0.conf. Turn SSH off first (the UI's own route), so
# Apply only reloads home and marks the edge files to copy.
rc=$(ui_post /edge /edge/ssh/off)
if is "$rc" 303; then pass "SSH access is turned off on the main UI, so Apply pushes nothing to the live edge"; else fail "SSH access is turned off on the main UI, so Apply pushes nothing to the live edge ($rc)"; fi
if fetch | grep -q '^Hostname:'; then pass "baseline: app.e2e.test is served before the live changes"; else fail "baseline: app.e2e.test is served before the live changes (a pre-existing outage, not caused by Apply)"; fi
# With SSH off, Apply only rewrites generated/edge; the user then copies it to the edge and runs `docker compose up -d`.
# Here the real edge runs straight from that directory, so installing is the same `up -d`, then waiting for the tunnel.
edge_install() {
	edge up -d --remove-orphans >/dev/null 2>&1 || true
	for _ in $(seq 1 30); do
		[ "$(docker inspect -f '{{.State.Health.Status}}' "$(edge ps -q tunnel)" 2>/dev/null)" = healthy ] && break
		sleep 2
	done
	for _ in $(seq 1 30); do fetch | grep -q '^Hostname:' && break; sleep 2; done
}
# What to look at when the edge or the agent port misbehaves after an Apply.
edge_diag() {
	local px tn gw
	px=$(docker ps -aq --filter label=com.docker.compose.project=hearthgate-e2e-edge --filter label=com.docker.compose.service=proxy | head -1)
	tn=$(docker ps -aq --filter label=com.docker.compose.project=hearthgate-e2e-edge --filter label=com.docker.compose.service=tunnel | head -1)
	gw=$(docker ps -aq --filter label=com.docker.compose.project=hearthgate-e2e --filter label=com.docker.compose.service=gateway | head -1)
	{
		echo "--- edge containers"; docker ps -a --filter label=com.docker.compose.project=hearthgate-e2e-edge --format '{{.Names}} {{.Status}} {{.CreatedAt}}' 2>&1 | head
		echo "--- generated dir"; ls -la "$WORK/generated" "$WORK/generated/edge" 2>&1 | head -20
		echo "--- edge services (state, restarts, started, exit)"; for c in $tn $px; do docker inspect -f '{{.Name}} {{.State.Status}} health={{if .State.Health}}{{.State.Health.Status}}{{end}} restarts={{.RestartCount}} started={{.State.StartedAt}} exit={{.State.ExitCode}}' "$c" 2>&1 | cut -c1-200; done
		echo "--- proxy log"; docker logs --tail 15 "$px" 2>&1 | cut -c1-200
		echo "--- tunnel log"; docker logs --tail 8 "$tn" 2>&1 | cut -c1-200
		echo "--- edge wg show (handshake age)"; docker exec "$tn" wg show 2>&1 | grep -E "interface|peer|endpoint|handshake|transfer" | head -6
		echo "--- date / proxy nginx processes"; date +%T; docker exec "$px" sh -c 'ps 2>/dev/null | grep -c "[n]ginx"' 2>&1 | head -2
		echo "--- fetch from the edge's own netns, then from home"; docker exec "$tn" sh -c 'nc -zv -w 2 127.0.0.1 443; nc -zv -w 2 10.210.0.2 443' 2>&1 | head -3
		echo "--- proxy state"; docker inspect -f 'RestartCount={{.RestartCount}} started={{.State.StartedAt}}' "$px" 2>&1 | cut -c1-200
		echo "--- running proxy nginx.conf listen lines"; docker exec "$px" grep -n listen /etc/nginx/nginx.conf 2>&1 | head -8
		echo "--- ss -ltn in the proxy"; docker exec "$px" sh -c 'ss -ltn 2>/dev/null || netstat -ltn' 2>&1 | head -10
		echo "--- edge firewall rules for 19191/19090 (tunnel)"; docker exec "$tn" sh -c 'iptables -S | grep -E "19191|19090|DROP|policy"' 2>&1 | head -12
		echo "--- gateway agent-ports and forwarding rules"; docker exec "$gw" sh -c 'cat /etc/hearthgate/agent-ports; iptables -S 2>&1 | grep -E "19191|19090"; wg show 2>&1 | head -6' 2>&1 | grep -v '^#' | head -14
		echo "--- gateway -> 10.210.0.1:19191 / :19090"; docker exec "$gw" sh -c 'nc -zv -w 3 10.210.0.1 19191; nc -zv -w 3 10.210.0.1 19090' 2>&1 | head -4
		echo "--- gateway log"; docker logs --tail 8 "$gw" 2>&1 | cut -c1-200
	} >&2 || true
}
# Waits until the original hostname is served again after the edge was recreated. The new tunnel cannot start the
# handshake (it has no endpoint for home), and WireGuard at home starts one only when home sends data into the tunnel
# (the 25 s keepalive alone does not, until its key is 2 minutes old). So each round sends one real packet from home
# to the edge, as an agent's traffic would: a request to the agent port the hub uses. Waits on the outcome, not a time.
public_back() {
	local _
	for _ in $(seq 1 45); do
		fetch | grep -q '^Hostname:' && return 0
		on hearthgate-mgmt wget -qO- -T 2 "http://gateway:$AGENT_PORT/" >/dev/null 2>&1 || true
		sleep 1
	done
	return 1
}
edge_sums() { (cd "$WORK/generated" && find edge -type f -exec md5sum {} + | sort -k2) > "$1"; }
chash() { { uc "$UI${1:-/hostnames/new}" | tr '\n' ' ' | grep -o '<input[^>]*name="config-hash"[^>]*>' | head -1 | sed -n 's/.*value="\([^"]*\)".*/\1/p'; } || true; }
newfetch() { curl -sk --max-time 10 --resolve "new.e2e.test:$HTTPS_PORT:127.0.0.1" "https://new.e2e.test:$HTTPS_PORT/"; }
tray_pending() { { uc "$UI/" | tr '\n' ' ' | grep -c 'href="/review"'; } || true; }
# The main project's hearthgate.yml is hand-written (ctl made it): the UI asks to adopt it before it edits it.
rc=$(ui_post /config /config/adopt --data-urlencode "config-hash=$(chash /config)")
if is "$rc" 303; then pass "the UI adopts the hand-written hearthgate.yml"; else fail "the UI adopts the hand-written hearthgate.yml ($rc)"; fi
rc_h=$(ui_post /hostnames/new /hostnames/add --data-urlencode hostname=new.e2e.test --data-urlencode target=e2e-app:80 --data-urlencode "config-hash=$(chash)")
rc_a=$(ui_post /agents/new /agents/add --data-urlencode name=newagent --data-urlencode target=e2e-agent:80 --data-urlencode listen=$NEW_AGENT_PORT --data-urlencode "config-hash=$(chash)")
if is "$rc_h$rc_a" 303303; then pass "the UI adds a hostname and an agent"; else fail "the UI adds a hostname and an agent ($rc_h $rc_a)"; fi
rv=$(uc "$UI/review" | tr '\n' ' ' || true)
if grep -q "new.e2e.test" <<<"$rv" && [ "$(tray_pending)" -ge 1 ]; then pass "both changes sit in the pending tray and Review shows them"; else fail "both changes sit in the pending tray and Review shows them"; fi
rev_hash=$(grep -o '<input[^>]*name="hash"[^>]*>' <<<"$rv" | head -1 | sed -n 's/.*value="\([^"]*\)".*/\1/p' || true)
edge_sums /tmp/edge-before.md5
rc=$(ui_post /review /apply --data-urlencode "hash=$rev_hash")
if is "$rc" 303; then pass "Apply starts from the reviewed hash"; else fail "Apply starts from the reviewed hash ($rc)"; fi
applied=0
for _ in $(seq 1 100); do
	if newfetch | grep -q '^Hostname:'; then applied=1; break; fi
	sleep 3
done
if [ "$applied" = 1 ]; then pass "home reloaded by itself: the new hostname is served through the edge"; else fail "home reloaded by itself: the new hostname is served through the edge"; fi
for _ in $(seq 1 60); do [ "$(tray_pending)" = 0 ] && break; sleep 3; done
if [ "$(tray_pending)" = 0 ]; then pass "the operation finished and nothing is pending"; else fail "the operation finished and nothing is pending"; fi
edge_install
hub_agent() { local _; for _ in $(seq 1 30); do on hearthgate-mgmt wget -qO- -T 3 "http://gateway:$NEW_AGENT_PORT/" 2>/dev/null | grep -q '^Hostname:' && return 0; sleep 2; done; return 1; }   # the recreated tunnel needs a moment to handshake
if hub_agent; then pass "the hub reaches the new agent at gateway:$NEW_AGENT_PORT"; else fail "the hub reaches the new agent at gateway:$NEW_AGENT_PORT"; edge_diag; fi
if fetch | grep -q '^Hostname:'; then pass "the original hostname still works after the change"; else fail "the original hostname still works after the change"; fi
rm -rf "$WORK/edge-with"; cp -a "$WORK/generated/edge" "$WORK/edge-with"
rc_h=$(ui_post /hostnames /hostnames/remove --data-urlencode hostname=new.e2e.test --data-urlencode "config-hash=$(chash)")
rc_a=$(ui_post /agents /agents/remove --data-urlencode name=newagent --data-urlencode "config-hash=$(chash)")
if is "$rc_h$rc_a" 303303; then pass "the UI removes the hostname and the agent"; else fail "the UI removes the hostname and the agent ($rc_h $rc_a)"; fi
rev_hash=$(uc "$UI/review" | tr '\n' ' ' | grep -o '<input[^>]*name="hash"[^>]*>' | head -1 | sed -n 's/.*value="\([^"]*\)".*/\1/p' || true)
ui_post /review /apply --data-urlencode "hash=$rev_hash" >/dev/null
sleep "$(ew 10)"
rm -rf "$WORK/edge-without"; cp -a "$WORK/generated/edge" "$WORK/edge-without"
edge_install
gone=0
for _ in $(seq 1 100); do
	if ! newfetch | grep -q '^Hostname:' && ! on hearthgate-mgmt wget -qO- -T 3 "http://gateway:$NEW_AGENT_PORT/" 2>/dev/null | grep -q '^Hostname:'; then gone=1; break; fi
	sleep 3
done
if [ "$gone" = 1 ]; then pass "after removing and applying, the hostname and the agent port are gone"; else fail "after removing and applying, the hostname and the agent port are gone"; fi
back=0; public_back && back=1   # the edge was just recreated: it waits for home to hand-shake again
if [ "$back" = 1 ]; then pass "the original hostname still works after the removal"; else fail "the original hostname still works after the removal"; edge_diag; fi
# EDGE_LOOP=N: repeat the edge swap (with the hostname/agent port, then without) N times, timing how long until the
# original hostname is served again (a stand-in for many Applies). Off by default.
if [ -n "${EDGE_LOOP:-}" ]; then
	swap() { docker run --rm -v "$WORK_MOUNT:/w" "$ALPINE" sh -c "cd /w/generated/edge && find . -mindepth 1 -maxdepth 1 ! -name .env -exec rm -rf {} + && cp -a /w/$1/. . && chown -R \$(stat -c %u:%g /w/$1/tunnel/wg0.conf) ."; }
	loopbad=0
	for i in $(seq 1 "$EDGE_LOOP"); do
		for variant in edge-with edge-without; do
			swap "$variant"
			edge up -d --remove-orphans >/dev/null 2>&1 || true
			t0=$(date +%s); ok=0
			public_back && ok=1
			echo "loop $i $variant: served=$ok after $(( $(date +%s) - t0 ))s"
			if [ "$ok" = 0 ]; then loopbad=$((loopbad + 1)); edge_diag; fi
		done
	done
	if [ "$loopbad" = 0 ]; then pass "the edge swap loop: the original hostname came back every time"; else fail "the edge swap loop: the original hostname came back every time ($loopbad failures)"; fi
fi
echo "skipped: the dmz warning (Docker Desktop: the UI's port does not answer on the dmz address)"

rm -f "$JAR"

echo "== ctl push over SSH (to a throwaway SSH server with a stand-in docker command)"
PUSH="$WORK/push"
mkdir -p "$PUSH/keys"
cat > "$PUSH/hearthgate.yml" <<EOF
edge:
  address: 198.51.100.7
  ssh: tester@host.docker.internal
  ssh_port: $SSH_PORT
publish:
  app.e2e.test: e2e-app:80
EOF
# Stands in for docker on this SSH server: it answers the questions deploy
# asks before it starts, and records everything else.
cat > "$PUSH/keys/docker-stub" <<'EOF'
#!/bin/sh
case "$*" in
	"version --format"*) echo 29.0.0 ;;
	"compose version --short") echo 2.40.0 ;;
	"compose ps"*) ;;
	*) echo "$@" | tee -a /tmp/docker-calls ;;
esac
EOF
docker run -d --name e2e-sshd -p "$SSH_PORT:22" -v "$(hostpath "$PUSH/keys"):/keys" "$ALPINE" sh -c '
	set -e
	apk add --no-cache openssh-server >/dev/null
	ssh-keygen -A >/dev/null
	ssh-keygen -q -t ed25519 -N "" -f /keys/id_ed25519
	adduser -D tester && echo "tester:$(head -c 18 /dev/urandom | base64)" | chpasswd 2>/dev/null
	mkdir -p /home/tester/.ssh
	cp /keys/id_ed25519.pub /home/tester/.ssh/authorized_keys
	chown -R tester /home/tester/.ssh && chmod 700 /home/tester/.ssh
	cp /keys/docker-stub /usr/local/bin/docker
	chmod +x /usr/local/bin/docker
	exec /usr/sbin/sshd -D -e' >/dev/null
for _ in $(seq 1 30); do
	docker exec e2e-sshd sh -c 'nc -z 127.0.0.1 22' >/dev/null 2>&1 && break
	sleep 1
done
pushctl() {
	docker run --rm --add-host host.docker.internal:host-gateway "${IMAGES[@]}" \
		-v "$(hostpath "$PUSH"):/work" -v "$(hostpath "$PUSH/keys"):/ssh:ro" --entrypoint ctl hearthgate:e2e "$@"
}
pushctl init >/dev/null
push_out=$(pushctl push 2>&1) && push_rc=0 || push_rc=$?
if [ "$push_rc" = 0 ]; then
	pass "ctl push connects with the mounted key and succeeds"
else
	fail "ctl push connects with the mounted key and succeeds"
	echo "$push_out"
fi
remote() { docker exec -u tester e2e-sshd sh -c "$1"; }
expect "push installed the whole bundle" remote 'cd ~/hearthgate && test -f docker-compose.yml -a -f proxy/nginx.conf -a -f tunnel/firewall.sh -a -f tunnel-init/90-hearthgate-boot -a -f tunnel/wg0.conf'
expect "push records the SSH user's ids for the WireGuard container" remote 'cd ~/hearthgate && grep -qx "HEARTHGATE_PUID=$(id -u)" .env && grep -qx "HEARTHGATE_PGID=$(id -g)" .env && test "$(stat -c %u:%g tunnel/wg0.conf)" = "$(id -u):$(id -g)"'
expect "pushed WireGuard config is private (mode 600)" remote 'test "$(stat -c %a ~/hearthgate/tunnel/wg0.conf)" = 600'
expect "push started the edge stack" remote 'grep -qx "compose up -d --remove-orphans" /tmp/docker-calls'
says "push shows the edge's own output as it arrives" "edge | compose up -d --remove-orphans" "$push_out"
says "push says what it copied and what to run next" "Copied 5 files to tester@host.docker.internal:hearthgate" "$push_out"
up_out=$(pushctl edge up 2>&1 || true)
says "edge up starts the installed stack" "edge | compose up -d --remove-orphans" "$up_out"

echo "== ctl deploy (same SSH server; no home is connected to it)"
docker exec -d e2e-sshd nc -l -p 80
sleep 1
busy_out=$(pushctl deploy -yes -wait 2 2>&1) && busy_rc=0 || busy_rc=$?
[ "$busy_rc" != 0 ] && pass "deploy fails while another program holds a public port on the VPS" || fail "deploy fails while another program holds a public port on the VPS"
says "it names the port" "1 port already in use on the VPS by another program: 80/tcp" "$busy_out"
says "it stops before changing anything" "Deploy stopped. Nothing was changed." "$busy_out"
docker exec e2e-sshd pkill nc || true
remote 'rm -f /tmp/docker-calls'
deploy_out=$(pushctl deploy -yes -wait 2 2>&1) && deploy_rc=0 || deploy_rc=$?
says "deploy checks Docker and Compose on the VPS first" "Docker 29.0.0 and Compose 2.40.0 on the VPS" "$deploy_out"
says "deploy finds the public ports free" "ports 443/tcp, 80/tcp, 51820/udp are free on the VPS" "$deploy_out"
says "deploy warns that the hostname has no DNS record" "warn  DNS: app.e2e.test does not resolve yet" "$deploy_out"
says "deploy pushes the bundle" "Copied 5 files" "$deploy_out"
expect "deploy started the edge stack" remote 'grep -qx "compose up -d --remove-orphans" /tmp/docker-calls'
says "deploy reports that home never connected" "Home has not connected." "$deploy_out"
[ "$deploy_rc" != 0 ] && pass "deploy fails when the tunnel does not come up" || fail "deploy fails when the tunnel does not come up"

expect "pushed bundle is identical to the rendered one" sh -c "docker exec -u tester e2e-sshd cat /home/tester/hearthgate/proxy/nginx.conf | cmp -s - '$PUSH/generated/edge/proxy/nginx.conf'"


echo "== SSH failures are explained"
first=$(echo "$push_out" | grep -c 'Fingerprint: SHA256:' || true)
[ "$first" = 1 ] && pass "the first connection shows the host key fingerprint" || { fail "the first connection shows the host key fingerprint"; echo "$push_out"; }
again=$(pushctl push 2>&1 || true)
if echo "$again" | grep -q 'Fingerprint\|Permanently added'; then fail "a known host key is not announced again"; echo "$again"; else pass "a known host key is not announced again"; fi

nokeys() { docker run --rm --add-host host.docker.internal:host-gateway -e HEARTHGATE_SSH_DIR_HOST=/home/me/.ssh "${IMAGES[@]}" \
	-v "$(hostpath "$PUSH"):/work" -v "$(hostpath "$PUSH/empty"):/ssh:ro" --entrypoint ctl hearthgate:e2e "$@"; }
mkdir -p "$PUSH/empty"
out=$(nokeys push 2>&1) && rc=0 || rc=$?
nokeys_out=$out
[ "$rc" != 0 ] && pass "push without a key fails" || fail "push without a key fails"
says "it says the sign-in was refused" 'refused the sign-in as "tester"' "$out"
says "it names the key folder on the host" "the key folder /home/me/.ssh is empty" "$out"
says "it says how to make and authorise a key" "ssh-keygen -t ed25519 && ssh-copy-id -i ~/.ssh/id_ed25519.pub -p $SSH_PORT tester@host.docker.internal" "$out"
says "it offers the manual install" "docker compose run --rm -T ctl bundle | ssh -p $SSH_PORT tester@host.docker.internal" "$out"
out=$(nokeys check 2>&1 || true)
says "check explains the same failure" "ctl had no key to offer" "$out"

remote 'rm -f ~/.ssh/authorized_keys'
out=$(pushctl push 2>&1 || true)
says "an unauthorised key is named, with the command to authorise it" "ssh-copy-id -i /ssh/id_ed25519.pub -p $SSH_PORT tester@host.docker.internal" "$out"
remote 'cp /keys/id_ed25519.pub ~/.ssh/authorized_keys'

docker exec e2e-sshd sh -c 'rm /etc/ssh/ssh_host_*_key* && ssh-keygen -A >/dev/null && kill -HUP 1'
sleep 2
out=$(pushctl push 2>&1 || true)
says "a changed host key stops the push with an explanation" "presented a different host key" "$out"
docker run --rm -v "$(hostpath "$PUSH"):/w" "$ALPINE" rm /w/generated/known_hosts
expect "push works again once the old host key is deleted" pushctl push

echo "== ctl bundle, installed through a plain ssh pipe"
remote 'rm -rf ~/hearthgate /tmp/docker-calls'
install=$(echo "$nokeys_out" | sed -n "s/.*| ssh [^']*'\\(.*\\)'\$/\\1/p" || true)
refuse "ctl bundle refuses to write the archive to a terminal" docker run --rm -t "${IMAGES[@]}" -v "$(hostpath "$PUSH"):/work" --entrypoint ctl hearthgate:e2e bundle
if [ -n "$install" ] && pushctl bundle | docker exec -i -u tester e2e-sshd sh -c "cd ~ && $install" >/dev/null 2>&1; then
	pass "the manual install command that ctl prints runs on the edge"
else
	fail "the manual install command that ctl prints runs on the edge (command: '$install')"
fi
expect "bundle installed the whole bundle and started the stack" remote 'cd ~/hearthgate && test -f docker-compose.yml -a -f tunnel/wg0.conf && grep -qx "compose up -d --remove-orphans" /tmp/docker-calls'

echo "== Failures on the edge and on the way to it are explained"
docker exec e2e-sshd rm /usr/local/bin/docker
out=$(pushctl push 2>&1 || true)
says "a VPS without Docker is explained" 'no `docker` command for user "tester"' "$out"

sed -i "s/ssh_port: $SSH_PORT/ssh_port: 12223/" "$PUSH/hearthgate.yml"
out=$(pushctl apply -yes -no-push 2>&1; pushctl push 2>&1 || true)
# Linux refuses the connection; Docker Desktop reports the port unreachable.
says "a wrong SSH port is explained" "edge.ssh_port" "$out"
says "a failed push says how to retry" "docker compose run --rm -T ctl bundle" "$out"

echo "== ctl init asks its questions and sets a project up in one run"
WIZ="$WORK/wizard"
mkdir -p "$WIZ"
wiz_out=$(docker run --rm -i "${IMAGES[@]}" -v "$(hostpath "$WIZ"):/work" --entrypoint ctl hearthgate:e2e init 2>&1 || true)
says "init writes only a starting hearthgate.yml" "Nothing else was generated yet" "$wiz_out"
sed -i -e "s|ubuntu@203.0.113.5|root@198.51.100.7|; s|203.0.113.5|198.51.100.7|; s|photos.example.com: immich-server:2283|photos.e2e.test: app:80|" "$WIZ/hearthgate.yml"
wiz_apply=$(docker run --rm -i "${IMAGES[@]}" -v "$(hostpath "$WIZ"):/work" --entrypoint ctl hearthgate:e2e init 2>&1 </dev/null || true)
says "a second init generates the keys from the answers" "Generated the tunnel keys" "$wiz_apply"
says "a second init points at deploy" "docker compose run --rm ctl deploy" "$wiz_apply"
expect "the edited hearthgate.yml keeps the answers after the second init" grep -q "ssh: root@198.51.100.7" "$WIZ/hearthgate.yml"

echo "== The home stack does not need an SSH folder to start ctl"
NOSSH="$WORK/nossh"
mkdir -p "$NOSSH/home"
cp "$ROOT/docker-compose.yml" "$NOSSH/"
sed -i "s|ghcr.io/[^ ]*|hearthgate:e2e|" "$NOSSH/docker-compose.yml"
# Capture first: piping into grep -q can cut compose off mid-output, and
# pipefail then fails the check even though init succeeded.
nossh_out=$(cd "$NOSSH" && HOME="$NOSSH/home" SSH_AUTH_SOCK= docker compose -p hearthgate-e2e-nossh run --rm -T ctl init 2>&1 || true)
says "ctl init runs for a user with no ~/.ssh and no agent" "Wrote a starting hearthgate.yml" "$nossh_out"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
