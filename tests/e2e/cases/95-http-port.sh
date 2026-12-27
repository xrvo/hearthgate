# The optional plain HTTP port for a reverse proxy (HEARTHGATE_HTTP_PORT), the
# way the README sets it up: a docker-compose.override.yml beside the compose
# file, and a network of the proxy's own. The proxy is a Caddy with its own
# certificate.
# - Without the override nothing listens there; with it the port isn't
#   published on the host, and the default route stays on hearthgate-lan;
# - through the proxy signing in works and live updates arrive;
# - a proxy that asks for the UI by another name gets the page that says so;
# - peers on hearthgate-mgmt and hearthgate-dmz are reset, as on 8484;
# - a port that can't be used stops the start with the reason.
#
# Needs no other case; runs last, since it recreates the hearthgate container.
# Leaves home as shipped, without the override.

echo "== The plain HTTP port for a reverse proxy"
PX_NET=e2e-proxy PX=e2e-proxy PX_PORT=8485
px_override() { # px_override <port>
	cat > "$WORK/docker-compose.override.yml" <<YML
services:
  hearthgate:
    environment:
      HEARTHGATE_HTTP_PORT: $1
    networks:
      proxy: {}
networks:
  proxy:
    name: $PX_NET
    external: true
YML
}
# px_get <network> <host> <port>: the sign-in page over plain HTTP from a container on the network.
px_get() { docker run --rm --network "$1" "$ALPINE" wget -q -T 5 -O- "http://$2:$3/login" 2>&1 || true; }
px_ip() { docker inspect -f "{{(index .NetworkSettings.Networks \"$1\").IPAddress}}" "$(home ps -q hearthgate)" 2>/dev/null || true; }

docker network create "$PX_NET" >/dev/null
home up -d hearthgate >/dev/null 2>&1 || true
ui_ready || true
out=$(px_get hearthgate-lan "$(px_ip hearthgate-lan)" "$PX_PORT")
if grep -q 'refused' <<<"$out"; then pass "as shipped, nothing listens on port $PX_PORT"; else fail "as shipped, nothing listens on port $PX_PORT ($(tr '\n' ' ' <<<"$out" | cut -c1-200))"; fi

px_override "$PX_PORT"
home up -d hearthgate >/dev/null 2>&1 || true
ui_ready || true
hg=$(home ps -q hearthgate)
says "with HEARTHGATE_HTTP_PORT set, the log names the port" "Also listening for plain HTTP on port $PX_PORT" "$(docker logs "$hg" 2>&1 || true)"
if [ -z "$(docker port "$hg" "$PX_PORT" 2>/dev/null || true)" ]; then pass "the port isn't published on the host"; else fail "the port isn't published on the host"; fi
if docker logs "$hg" 2>&1 | grep -q "default route"; then fail "the proxy's network leaves the default route alone"; else pass "the proxy's network leaves the default route alone"; fi

# The browser's side: a session through the proxy, from a clean cookie jar.
docker run -d --name "$PX" --network "$PX_NET" -p 127.0.0.1::8443 caddy:2.11-alpine \
	caddy reverse-proxy --from https://localhost:8443 --to "hearthgate:$PX_PORT" --internal-certs >/dev/null
px_ui="https://localhost:$(docker port "$PX" 8443/tcp | head -1 | sed 's/.*://')"
ui_main=$UI jar_main=$JAR
ui_signin || ui_claim "$hg" || true # a run of this case alone has no password yet
ui_use "$px_ui" "$RUN/ui-proxy.jar"
ui_ready || true
if ui_signin; then pass "signing in works through the proxy"; else fail "signing in works through the proxy"; fi
page=/ # the wizard, when no case before this one did the setup
[ "$(ui_code /)" = 200 ] || page=/setup
view=$(ui_get "$page" | sed -n 's/.*data-live-view="\([^"]*\)".*/\1/p')
[ -n "$view" ] || view=setup
live=$(_uc -N --max-time 8 -D - "$UI/live?view=$view" 2>/dev/null || true)
if grep -qi '^content-type: text/event-stream' <<<"$live" && grep -qE '^(event|data|:|id|retry)' <<<"$live"; then pass "live updates arrive through the proxy"; else fail "live updates arrive through the proxy ($(tr '\r\n' '  ' <<<"$live" | cut -c1-200))"; fi
refused=$(_uc -X POST -H "Origin: https://other.e2e.test" --data-urlencode "password=$UI_PW" "$UI/login" || true)
says "a sign-in under another name than the proxy passes on is refused, and says what to set" "pass on the Host header" "$refused"
ui_use "$ui_main" "$jar_main"

# Who may connect: the proxy's network, not the apps' or the hubs'.
says "a container on the proxy's network gets the sign-in page" "<title>Sign in" "$(px_get "$PX_NET" hearthgate "$PX_PORT")"
out=$(px_get hearthgate-mgmt "$(px_ip hearthgate-mgmt)" "$PX_PORT")
if grep -q 'reset by peer' <<<"$out" && ! grep -q '<title>' <<<"$out"; then pass "from hearthgate-mgmt, a connection to port $PX_PORT is reset"; else fail "from hearthgate-mgmt, a connection to port $PX_PORT is reset ($(tr '\n' ' ' <<<"$out" | cut -c1-200))"; fi
if docker info -f '{{.OperatingSystem}}' 2>/dev/null | grep -q 'Docker Desktop'; then
	skip "a dmz container can't reach port $PX_PORT (Docker Desktop routes between its networks: README)"
else
	docker network inspect hearthgate-dmz >/dev/null 2>&1 || home create caddy >/dev/null 2>&1 || true
	for net in hearthgate-lan "$PX_NET"; do
		out=$(px_get hearthgate-dmz "$(px_ip "$net")" "$PX_PORT")
		if [ -n "$out" ] && ! grep -q '<title>' <<<"$out"; then pass "from hearthgate-dmz, Hearthgate's address on $net doesn't answer on port $PX_PORT"; else fail "from hearthgate-dmz, Hearthgate's address on $net doesn't answer on port $PX_PORT"; fi
	done
fi

# A port that can't be used.
px_override 8484
home up -d hearthgate >/dev/null 2>&1 || true
bad=
for _ in $(seq 1 15); do
	bad=$(docker logs "$(home ps -aq hearthgate)" 2>&1 || true)
	grep -q "HEARTHGATE_HTTP_PORT can't be 8484" <<<"$bad" && break
	sleep 1
done
says "the UI's own port is refused at the start, with the reason" "HEARTHGATE_HTTP_PORT can't be 8484" "$bad"

rm -f "$WORK/docker-compose.override.yml"
docker rm -f "$PX" >/dev/null 2>&1 || true
home up -d hearthgate >/dev/null 2>&1 || true
docker network rm "$PX_NET" >/dev/null 2>&1 || true
if ui_ready && ui_signin; then pass "without the override the UI is back as shipped"; else fail "without the override the UI is back as shipped"; fi
