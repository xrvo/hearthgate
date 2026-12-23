# Security model, from the wrong side: what each firewall and the
# UI refuse, on the running stacks.
#
# - Home WireGuard (home-noflush.rules) forwards only tunnel -> Caddy :443/:80
#   and mgmt -> gateway:45800-45899 -> the edge. A container on hearthgate-dmz
#   that routes mgmt, the tunnel and the edge network through home WireGuard
#   reaches none of them; a hub on mgmt reaches the edge only through
#   gateway's agent range, never the tunnel, the edge network or dmz.
# - Edge WireGuard (edge-noflush.rules) forwards only nginx -> home :443/:80
#   (DNAT'd from its own address) and the tunnel's agent range -> nginx. From
#   nginx's network namespace (its address, 10.211.0.3) and from an agent-like
#   container on hearthgate-edge, routing home's networks through edge
#   WireGuard opens nothing but nginx's two ports.
# - The UI resets a connection from mgmt (a container, or the host by its mgmt
#   bridge address) and serves the sign-in page from hearthgate-lan. It decides
#   by the peer only, so on Linux a mgmt or dmz container must not reach
#   it at its lan address either: Docker keeps its networks apart. Docker
#   Desktop routes between them (see README), so that check is skipped there.
#   Hearthgate's default route is on lan (Docker picks it by
#   network name), and its start-up log has no route warning.
# - The Edge page's checks run ProbeHome against the real edge: 443 and 80
#   answer, 22, 53, 2019, 45899 and the agent's port stay closed.
# - Home's FORWARD drops none of the allowed traffic, and Caddy looks app names
#   up on Docker's networks only.
#
# Every refusal has a control next to it: the target answers from its own
# network (or the allowed path works), and the refusing WireGuard's DROP
# policy counters move, so the probe reached that firewall and wasn't lost
# before it. A refusal that answers is a hole: the check says which rules file.
#
# Needs case 70 (SSH_OK=1); works whether or not 72-76 ran (the VPS's
# address and the agent are read, not assumed). Leaves nothing running.

echo "== Boundaries: the firewalls, ProbeHome and the mgmt refusal"
if [ "${SSH_OK:-0}" != 1 ]; then
	skip "boundaries (needs case 70's SSH-installed edge)"
else
	PROBES="e2e-probe-dmz e2e-probe-mgmt e2e-probe-edge e2e-probe-nginx"
	# The addresses the compose files fix (docker-compose.yml, the edge's compose.yml).
	HOME_WG_DMZ=10.210.1.2 GATEWAY=10.210.2.2 CADDY=10.210.1.3
	TUN_EDGE=10.210.0.1 TUN_HOME=10.210.0.2 EDGE_WG=10.211.0.2 NGINX=10.211.0.3
	# ip_on <container> <network>: its address there.
	ip_on() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1" 2>/dev/null || true; }
	# tcp_open <probe> <ip> <port>: a TCP connect from the probe container within 2 s.
	tcp_open() { docker exec "$1" nc -z -w 2 "$2" "$3" >/dev/null 2>&1; }
	# drops <container>: packets its INPUT and FORWARD DROP policies have dropped.
	drops() { docker exec "$1" sh -c 'iptables -nvxL INPUT; iptables -nvxL FORWARD' 2>/dev/null | awk '/^Chain .*policy DROP/ {s += $5} END {print s + 0}'; }
	# With br_netfilter loaded (an older Docker engine, Kubernetes, or a
	# sandbox run with one, loads it for the whole kernel), packets between
	# containers on one Docker bridge also pass this host's own firewall, which
	# drops a probe for another network's container before the WireGuard
	# container sees it. The port is still checked closed; only which DROP
	# stopped it can't be seen, so that part is skipped with the reason.
	BRIDGE_NF=$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || echo 0)
	[ "$BRIDGE_NF" = 1 ] && echo "  note  this host filters bridged traffic (br_netfilter is loaded): the WireGuard DROP-counter checks are skipped (failed with E2E_STRICT=1); sudo modprobe -r br_netfilter runs them"
	# reaches <description> <probe> <ip> <port>: a control; the connect must succeed.
	reaches() { if tcp_open "$2" "$3" "$4"; then pass "$1"; else fail "$1 ($3:$4 does not answer: the probe itself is broken)"; fi; }
	# blocked <description> <probe> <wg-container> <rules-file> <ip> <port>: the
	# connect must fail and the WireGuard container's DROP counters must move.
	blocked() {
		local before after
		before=$(drops "$3")
		if tcp_open "$2" "$5" "$6"; then
			fail "$1: $5:$6 ANSWERED. Security hole: $4 lets it through"
			return
		fi
		after=$(drops "$3")
		if [ "${after:-0}" -gt "${before:-0}" ]; then pass "$1"
		elif [ "$BRIDGE_NF" = 1 ]; then
			# E2E_STRICT=1 (CI) makes this a failure, so CI can't pass without the counter checks.
			if [ "${E2E_STRICT:-}" = 1 ]; then fail "$1: closed, but this host's firewall sees bridged traffic first (br_netfilter), so $4's DROP counters can't show it stopped it (E2E_STRICT)"
			else skip "$1: closed, but this host's firewall sees bridged traffic first (br_netfilter), so $4's DROP counters can't show it stopped it"; fi
		else fail "$1: refused, but $4's DROP policies did not count it, so the probe never reached that firewall"; fi
	}
	# probe <name> <network> <route...>: a throwaway alpine with NET_ADMIN on the network, the routes added.
	probe() {
		local name=$1 net=$2 r
		shift 2
		docker run -d --name "$name" --cap-add NET_ADMIN --network "$net" "$ALPINE" sleep 900 >/dev/null || return 1
		for r in "$@"; do docker exec "$name" ip route replace $r || return 1; done
	}

	docker rm -f $PROBES >/dev/null 2>&1 || true
	if wait_handshake 60 && ce2_fetch_ok app.e2e.test 60; then pass "the tunnel is up and app.e2e.test answers before the probes"; else fail "the tunnel is up and app.e2e.test answers before the probes"; fi
	home_wg=$(home ps -q wireguard)
	edge_wg=$(edge ps -q wireguard)
	edge_nginx=$(edge ps -q nginx)
	hg=$(home ps -q hearthgate)
	HG_MGMT=$(ip_on "$hg" hearthgate-mgmt)
	HG_LAN=$(ip_on "$hg" hearthgate-lan)
	VPS_IP=$(ip_on "$VPS" hearthgate-mgmt)
	AGENT_IP=""
	[ "$(docker inspect -f '{{.State.Running}}' e2e-agent 2>/dev/null)" = true ] && AGENT_IP=$(ip_on e2e-agent hearthgate-edge)
	HOME_RULES="home-noflush.rules (internal/render/home.go)"
	EDGE_RULES="edge-noflush.rules (internal/render/edge.go)"

	if probe e2e-probe-dmz hearthgate-dmz "10.210.2.0/24 via $HOME_WG_DMZ" "10.210.0.0/30 via $HOME_WG_DMZ" "10.211.0.0/24 via $HOME_WG_DMZ" &&
		probe e2e-probe-mgmt hearthgate-mgmt "10.210.0.0/30 via $GATEWAY" "10.211.0.0/24 via $GATEWAY" "10.210.1.0/24 via $GATEWAY" &&
		probe e2e-probe-edge hearthgate-edge "10.210.0.0/30 via $EDGE_WG" "10.210.1.0/24 via $EDGE_WG" "10.210.2.0/24 via $EDGE_WG" &&
		probe e2e-probe-nginx "container:$edge_nginx" "10.210.0.0/30 via $EDGE_WG" "10.210.1.0/24 via $EDGE_WG" "10.210.2.0/24 via $EDGE_WG"; then
		pass "probe containers on dmz, mgmt, the edge network and in nginx's namespace route home's and the edge's networks through WireGuard"
	else
		fail "probe containers start with their routes"
	fi

	# Controls: each target answers from its own network.
	reaches "control: a dmz container reaches Caddy at $CADDY:443" e2e-probe-dmz "$CADDY" 443
	reaches "control: a mgmt container reaches the VPS's sshd at $VPS_IP:22" e2e-probe-mgmt "$VPS_IP" 22
	reaches "control: a mgmt container connects to Hearthgate's mgmt address $HG_MGMT:8484" e2e-probe-mgmt "$HG_MGMT" 8484
	reaches "control: a hub on mgmt reaches the edge's answer at gateway:45899 (allowed path)" e2e-probe-mgmt gateway 45899
	reaches "control: an edge-network container reaches nginx at $NGINX:443" e2e-probe-edge "$NGINX" 443
	if [ -n "$AGENT_IP" ]; then
		reaches "control: a hub on mgmt reaches the agent at gateway:45800" e2e-probe-mgmt gateway 45800
		reaches "control: an edge-network container reaches the agent at $AGENT_IP:80" e2e-probe-edge "$AGENT_IP" 80
	else
		skip "agent controls (no e2e-agent: case 72 did not run)"
	fi
	reaches "control: nginx reaches home :443 through edge WireGuard ($EDGE_WG:443, allowed path)" e2e-probe-nginx "$EDGE_WG" 443
	reaches "control: nginx reaches home :80 through edge WireGuard ($EDGE_WG:80)" e2e-probe-nginx "$EDGE_WG" 80

	echo "-- dmz -> mgmt, the tunnel and the edge network through home WireGuard"
	blocked "dmz cannot reach the VPS on mgmt ($VPS_IP:22)" e2e-probe-dmz "$home_wg" "$HOME_RULES" "$VPS_IP" 22
	blocked "dmz cannot reach Hearthgate on mgmt ($HG_MGMT:8484)" e2e-probe-dmz "$home_wg" "$HOME_RULES" "$HG_MGMT" 8484
	blocked "dmz cannot use gateway's agent range ($GATEWAY:45800)" e2e-probe-dmz "$home_wg" "$HOME_RULES" "$GATEWAY" 45800
	blocked "dmz cannot reach the edge's tunnel end ($TUN_EDGE:45899)" e2e-probe-dmz "$home_wg" "$HOME_RULES" "$TUN_EDGE" 45899
	blocked "dmz cannot reach the edge's tunnel end ($TUN_EDGE:45800)" e2e-probe-dmz "$home_wg" "$HOME_RULES" "$TUN_EDGE" 45800
	blocked "dmz cannot reach edge nginx ($NGINX:443)" e2e-probe-dmz "$home_wg" "$HOME_RULES" "$NGINX" 443
	[ -n "$AGENT_IP" ] && blocked "dmz cannot reach the agent on the edge network ($AGENT_IP:80)" e2e-probe-dmz "$home_wg" "$HOME_RULES" "$AGENT_IP" 80

	echo "-- mgmt: only gateway's agent range"
	blocked "mgmt cannot open gateway:22" e2e-probe-mgmt "$home_wg" "$HOME_RULES" "$GATEWAY" 22
	blocked "mgmt cannot open gateway:443" e2e-probe-mgmt "$home_wg" "$HOME_RULES" "$GATEWAY" 443
	blocked "mgmt cannot open gateway:2019" e2e-probe-mgmt "$home_wg" "$HOME_RULES" "$GATEWAY" 2019
	blocked "mgmt cannot reach home's tunnel end ($TUN_HOME:443)" e2e-probe-mgmt "$home_wg" "$HOME_RULES" "$TUN_HOME" 443
	blocked "mgmt cannot reach the edge's tunnel end without gateway's DNAT ($TUN_EDGE:45899)" e2e-probe-mgmt "$home_wg" "$HOME_RULES" "$TUN_EDGE" 45899
	blocked "mgmt cannot reach edge nginx directly ($NGINX:45899)" e2e-probe-mgmt "$home_wg" "$HOME_RULES" "$NGINX" 45899
	[ -n "$AGENT_IP" ] && blocked "mgmt cannot reach the agent directly ($AGENT_IP:80)" e2e-probe-mgmt "$home_wg" "$HOME_RULES" "$AGENT_IP" 80
	blocked "mgmt cannot reach Caddy on dmz through home WireGuard ($CADDY:443)" e2e-probe-mgmt "$home_wg" "$HOME_RULES" "$CADDY" 443

	echo "-- nginx: only home :443 and :80"
	blocked "nginx cannot open edge WireGuard's :22" e2e-probe-nginx "$edge_wg" "$EDGE_RULES" "$EDGE_WG" 22
	blocked "nginx cannot open edge WireGuard's :45800" e2e-probe-nginx "$edge_wg" "$EDGE_RULES" "$EDGE_WG" 45800
	for port in 443 80 8484 22 2019; do
		blocked "nginx cannot reach home's tunnel end without the DNAT ($TUN_HOME:$port)" e2e-probe-nginx "$edge_wg" "$EDGE_RULES" "$TUN_HOME" "$port"
	done
	blocked "nginx cannot reach Caddy on dmz ($CADDY:443)" e2e-probe-nginx "$edge_wg" "$EDGE_RULES" "$CADDY" 443
	blocked "nginx cannot reach gateway on mgmt ($GATEWAY:45800)" e2e-probe-nginx "$edge_wg" "$EDGE_RULES" "$GATEWAY" 45800
	blocked "nginx cannot reach the VPS on mgmt ($VPS_IP:22)" e2e-probe-nginx "$edge_wg" "$EDGE_RULES" "$VPS_IP" 22
	blocked "nginx cannot reach Hearthgate on mgmt ($HG_MGMT:8484)" e2e-probe-nginx "$edge_wg" "$EDGE_RULES" "$HG_MGMT" 8484

	echo "-- an agent on the edge network: nothing through the tunnel"
	blocked "an edge-network container cannot use nginx's path ($EDGE_WG:443)" e2e-probe-edge "$edge_wg" "$EDGE_RULES" "$EDGE_WG" 443
	blocked "an edge-network container cannot use nginx's path ($EDGE_WG:80)" e2e-probe-edge "$edge_wg" "$EDGE_RULES" "$EDGE_WG" 80
	blocked "an edge-network container cannot reach home's tunnel end ($TUN_HOME:443)" e2e-probe-edge "$edge_wg" "$EDGE_RULES" "$TUN_HOME" 443
	blocked "an edge-network container cannot reach home's tunnel end ($TUN_HOME:80)" e2e-probe-edge "$edge_wg" "$EDGE_RULES" "$TUN_HOME" 80
	blocked "an edge-network container cannot reach Caddy on dmz ($CADDY:443)" e2e-probe-edge "$edge_wg" "$EDGE_RULES" "$CADDY" 443
	blocked "an edge-network container cannot reach gateway on mgmt ($GATEWAY:45800)" e2e-probe-edge "$edge_wg" "$EDGE_RULES" "$GATEWAY" 45800
	blocked "an edge-network container cannot reach the VPS on mgmt ($VPS_IP:22)" e2e-probe-edge "$edge_wg" "$EDGE_RULES" "$VPS_IP" 22

	docker exec e2e-probe-nginx sh -c 'ip route del 10.210.0.0/30; ip route del 10.210.1.0/24; ip route del 10.210.2.0/24' >/dev/null 2>&1 || true
	if ce2_fetch_ok app.e2e.test 30; then pass "after the probes app.e2e.test still answers"; else fail "after the probes app.e2e.test still answers"; fi

	echo "-- the UI from mgmt and dmz"
	# No gw_priority in docker-compose.yml; Docker picks by network name.
	# Read inside Hearthgate's namespace: the default route's interface holds
	# its lan address, and the start-up log has no default-route warning.
	rt=$(docker run --rm --network "container:$hg" "$ALPINE" sh -c 'd=$(ip -4 route show default | sed -n "s/.* dev \([^ ]*\).*/\1/p;q"); ip -o -4 addr show dev "$d"' 2>&1 || true)
	if grep -qE " inet $HG_LAN/" <<<"$rt"; then
		pass "Hearthgate's default route is on hearthgate-lan ($HG_LAN)"
	else
		fail "Hearthgate's default route is on hearthgate-lan ($HG_LAN): $(awk '{print $2, $4}' <<<"$rt" | tr '\n' ' ')"
	fi
	if docker logs "$hg" 2>&1 | grep -q "default route"; then fail "Hearthgate's start-up log has no default-route warning"; else pass "Hearthgate's start-up log has no default-route warning"; fi
	lan_out=$(docker run --rm --network hearthgate-lan "$ALPINE" wget -q -T 5 --no-check-certificate -O- "https://$HG_LAN:8484/login" 2>&1 || true)
	says "control: from hearthgate-lan, https://$HG_LAN:8484 serves the sign-in page" "<title>Sign in" "$lan_out"
	# reset_from <description> <output of a wget to the UI>: reset before TLS, no page.
	reset_from() {
		if grep -q 'reset by peer' <<<"$2" && ! grep -q '<title>' <<<"$2"; then pass "$1"; else fail "$1 (refuseMgmt, cmd/web/server.go): $(tr '\n' ' ' <<<"$2" | cut -c1-200)"; fi
	}
	mgmt_out=$(docker exec e2e-probe-mgmt wget -q -T 5 --no-check-certificate -O- "https://$HG_MGMT:8484/login" 2>&1 || true)
	reset_from "from hearthgate-mgmt, a connection to $HG_MGMT:8484 is reset before TLS" "$mgmt_out"
	host_src=$(docker run --rm --network host "$ALPINE" ip route get "$HG_MGMT" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
	host_out=$(docker run --rm --network host "$ALPINE" wget -q -T 5 --no-check-certificate -O- "https://$HG_MGMT:8484/login" 2>&1 || true)
	reset_from "from the engine's host (source ${host_src:-unknown}, the mgmt bridge), a connection to $HG_MGMT:8484 is reset before TLS" "$host_out"
	if docker info -f '{{.OperatingSystem}}' 2>/dev/null | grep -q 'Docker Desktop'; then
		skip "mgmt and dmz containers can't reach the UI at its lan address $HG_LAN:8484 (Docker Desktop routes between its networks: README)"
	else
		for p in e2e-probe-mgmt e2e-probe-dmz; do
			out=$(docker exec "$p" wget -q -T 5 --no-check-certificate -O- "https://$HG_LAN:8484/login" 2>&1) && rc=0 || rc=$?
			if [ "$rc" != 0 ] && ! grep -q '<title>' <<<"$out"; then
				pass "from ${p#e2e-probe-}, a TLS request to Hearthgate's lan address $HG_LAN:8484 fails ($(tr '\n' ' ' <<<"$out" | cut -c1-60))"
			else
				fail "from ${p#e2e-probe-}, a TLS request to Hearthgate's lan address $HG_LAN:8484 fails: it ANSWERED. Docker routes between its networks here, and refuseMgmt (peer only) can't see the peer is on ${p#e2e-probe-}"
			fi
		done
	fi
	docker rm -f $PROBES >/dev/null 2>&1 || true

	echo "-- ProbeHome from the Edge page, against the real edge"
	rc=$(op_post /edge /edge/check)
	done_=0
	for _ in $(seq 1 60); do
		grep -q 'probed from the edge done' <<<"$(ui_text /ops)" && { done_=1; break; }
		sleep 2
	done
	if [ "$rc" = 303 ] && [ "$done_" = 1 ]; then pass "Run all checks on the Edge page probes the home firewall from the edge"; else fail "Run all checks probes the home firewall from the edge ($rc)"; ui_text /ops | cut -c1-500; fi
	probed=$(ui_text /ops | grep -o 'probed from the edge done.*' || true)
	for want in "edge reaches the home gateway on 443" "edge reaches the home gateway on 80" \
		"home port 22 is closed to the edge" "home port 53 is closed to the edge" \
		"home port 2019 is closed to the edge" "home port 45899 is closed to the edge"; do
		says "ProbeHome: $want" "$want" "$probed"
	done
	if [ -n "$AGENT_IP" ]; then says "ProbeHome: home port 45800 (the agent's) is closed to the edge" "home port 45800 is closed to the edge" "$probed"; fi
	if grep -qE 'is OPEN to the edge|cannot reach the home gateway|no probe result|could not probe' <<<"$probed"; then
		fail "ProbeHome reports nothing open or missing: $(grep -oE '[^.]{0,60}(is OPEN to the edge|cannot reach the home gateway|no probe result|could not probe)' <<<"$probed" | head -3 | tr '\n' ' ')"
	else
		pass "ProbeHome reports nothing open or missing"
	fi

	echo "-- after all of that traffic"
	# Visitors, hubs and probes have all passed: the rule in front of FORWARD's
	# accepts is loaded and has dropped none of their packets.
	rule=$(docker exec "$home_wg" iptables -nvxL FORWARD 2>/dev/null | grep 'ctdir REPLY' || true)
	if [ "$(awk '{print $1, $3}' <<<"$rule")" = "0 DROP" ]; then
		pass "home's rule for new connections from the tunnel is loaded and dropped no visitor, hub or probe"
	else
		fail "home's rule for new connections from the tunnel is loaded and dropped no visitor, hub or probe (got: $rule)"
	fi
	if ce2_fetch_ok app.e2e.test 30; then pass "a visitor still reaches app.e2e.test"; else fail "a visitor still reaches app.e2e.test"; fi
	if [ -n "$AGENT_IP" ]; then
		if docker run --rm --network hearthgate-mgmt "$ALPINE" nc -z -w 5 gateway 45800; then pass "a hub still reaches the agent at gateway:45800"; else fail "a hub still reaches the agent at gateway:45800"; fi
	fi
	# Caddy looks app names up on hearthgate-dmz only (dns_search and dns_opt).
	resolv=$(home exec -T caddy cat /etc/resolv.conf 2>/dev/null | tr -d '\r' || true)
	if grep -qE '^options .*ndots:1' <<<"$resolv" && ! grep -qE '^search +[^. ]' <<<"$resolv"; then
		pass "Caddy's resolver keeps names without a dot on Docker's networks"
	else
		fail "Caddy's resolver keeps names without a dot on Docker's networks (got: $(tr '\n' ';' <<<"$resolv"))"
	fi
fi
