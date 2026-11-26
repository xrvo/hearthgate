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
	docker rm -f e2e-app e2e-agent e2e-sshd e2e-edge-ssh >/dev/null 2>&1 || true
	docker compose -p hearthgate-e2e down -v --remove-orphans >/dev/null 2>&1 || true
	docker compose -p hearthgate-e2e-edge down -v --remove-orphans >/dev/null 2>&1 || true
	docker compose -p hearthgate-e2e-nossh down -v --remove-orphans >/dev/null 2>&1 || true
	# Generated files may belong to the container user, so remove them from a container.
	docker run --rm -v "$WORK_MOUNT:/w" "$ALPINE" sh -c 'rm -rf /w/generated /w/.env /w/push /w/nossh /w/edgekeys /w/wizard' >/dev/null 2>&1 || true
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
docker build -q -t hearthgate:e2e "$(hostpath "$ROOT")" >/dev/null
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
tok() { { uc "$UI$1" | tr '\n' ' ' | grep -o '<input[^>]*name="csrf"[^>]*>' | head -1 | sed -n 's/.*value="\([^"]*\)".*/\1/p'; } || true; }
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
sleep 45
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
else
	fail "found the edge's tunnel container"
fi

# Z5: a hostile line in the edge's log renders inert: needs the UI's SSH set up, which Z6 does (see its wizard flow).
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
expect "push installed the whole bundle" remote 'cd ~/hearthgate && test -f docker-compose.yml -a -f proxy/nginx.conf -a -f tunnel/firewall.sh -a -f tunnel/wg0.conf'
expect "push records the SSH user's ids for the WireGuard container" remote 'cd ~/hearthgate && grep -qx "HEARTHGATE_PUID=$(id -u)" .env && grep -qx "HEARTHGATE_PGID=$(id -g)" .env && test "$(stat -c %u:%g tunnel/wg0.conf)" = "$(id -u):$(id -g)"'
expect "pushed WireGuard config is private (mode 600)" remote 'test "$(stat -c %a ~/hearthgate/tunnel/wg0.conf)" = 600'
expect "push started the edge stack" remote 'grep -qx "compose up -d --remove-orphans" /tmp/docker-calls'
says "push shows the edge's own output as it arrives" "edge | compose up -d --remove-orphans" "$push_out"
says "push says what it copied and what to run next" "Copied 4 files to tester@host.docker.internal:hearthgate" "$push_out"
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
says "deploy pushes the bundle" "Copied 4 files" "$deploy_out"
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
