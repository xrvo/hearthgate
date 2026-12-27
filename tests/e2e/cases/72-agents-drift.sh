# Agents and drift over SSH: an agent added on the
# Agents page and applied reaches the edge as an nginx reload, with no
# restart at home or on the edge and the tunnel up throughout; a hub on
# hearthgate-mgmt reaches it at gateway:<port>; the page reads it Answering,
# Down once its container stops, and "Not on the edge" when the edge's
# nginx.conf lacks its server. That last state is a hand edit on the VPS: the
# Edge page shows it as drift, and "Update the edge to match" repairs it.
#
# Needs case 70 (SSH_OK=1). Leaves the agent e2e-agent (whoami on
# hearthgate-edge) running and configured as "whoami" on port 45800.

echo "== Step 3: an agent over SSH (up, down, missing), drift and its repair"
# agent_row: the Agents page's row for the agent, as text.
# awk, not sed, splits the rows: BSD sed writes "\n" in a replacement as "n".
agent_row() { ui_get /agents | awk '{gsub(/<\/tr>/, "\n"); print}' | grep 'e2e-agent:80' | sed 's/<[^>]*>/ /g' | tr -s ' ' || true; }
# agent_wait <seconds> <ERE>: until the row matches.
agent_wait() {
	local _
	for _ in $(seq 1 "$(( $1 / 3 ))"); do
		grep -qE -- "$2" <<<"$(agent_row)" && return 0
		sleep 3
	done
	return 1
}
# hub_get: what a hub on hearthgate-mgmt gets from gateway:45800.
hub_get() { docker run --rm --network hearthgate-mgmt "$ALPINE" wget -qO- -T 8 http://gateway:45800/ 2>/dev/null || true; }

if [ "${SSH_OK:-0}" != 1 ]; then
	skip "agents and drift over SSH (needs case 70's SSH-installed edge)"
else
	docker rm -f e2e-agent >/dev/null 2>&1 || true
	docker run -d --name e2e-agent --network hearthgate-edge "$WHOAMI" >/dev/null
	wg_ids="$(home ps -q wireguard) $(edge ps -q wireguard)"
	# shellcheck disable=SC2086
	wg_before=$(started $wg_ids)

	rc=$(ui_post /agents/new /agents/add --data-urlencode name=whoami --data-urlencode target=e2e-agent:80 --data-urlencode port=)
	if [ "$rc" = 303 ]; then pass "the Agents page adds whoami -> e2e-agent:80"; else fail "the Agents page adds whoami -> e2e-agent:80 ($rc)"; fi
	cfg_yml=$(vol_cat "${HOME_PROJECT}_hearthgate" hearthgate.yml 2>/dev/null || true)
	if grep -qE '^[[:space:]]*port:[[:space:]]*45800$' <<<"$cfg_yml" && ! grep -qE '^[[:space:]]*listen:' <<<"$cfg_yml"; then pass "hearthgate.yml stores the agent with port, not listen"; else fail "hearthgate.yml stores the agent with port, not listen"; echo "$cfg_yml" | tail -15; fi
	review=$(ui_get /changes)
	if grep -q 'nginx.conf' <<<"$review" && ! grep -q '<span class="mono small">[^<]*wg0.conf' <<<"$review"; then pass "Changes updates edge nginx.conf and no wg0.conf"; else fail "Changes updates edge nginx.conf and no wg0.conf"; grep -o '<span class="mono small">[^<]*</span>' <<<"$review" | head -5 || true; fi
	rc=$(ui_post /changes /apply --data-urlencode "hash=$(ui_field "$review" hash)")
	if [ "$rc" = 303 ]; then pass "Apply starts"; else fail "Apply starts ($rc)"; fi
	if agent_wait 120 'Answering'; then pass "the agent shows up: Answering"; else fail "the agent shows up: Answering ($(agent_row))"; fi
	if grep -q 'Hostname:' <<<"$(hub_get)"; then pass "a hub on hearthgate-mgmt reaches the agent at gateway:45800"; else fail "a hub on hearthgate-mgmt reaches the agent at gateway:45800"; fi
	grep -q '# Agent whoami' "$EDGE_DIR/nginx/nginx.conf" && pass "the edge's nginx.conf has the agent's server" || fail "the edge's nginx.conf has the agent's server"
	# shellcheck disable=SC2086
	wg_after=$(started $wg_ids)
	if [ "$wg_before" = "$wg_after" ]; then pass "no WireGuard restarted, at home or on the edge"; else fail "no WireGuard restarted ($wg_before -> $wg_after)"; fi
	if [ "$(edge_hs)" -gt 0 ] 2>/dev/null && ce2_fetch_ok app.e2e.test 20; then pass "the tunnel stayed up: app.e2e.test still answers"; else fail "the tunnel stayed up: app.e2e.test still answers"; fi

	docker stop e2e-agent >/dev/null
	if agent_wait 120 '(^| )Down( |$)'; then pass "the agent's container stopped: Down"; else fail "the agent's container stopped: Down ($(agent_row))"; fi
	docker start e2e-agent >/dev/null
	if agent_wait 120 'Answering'; then pass "started again: Answering"; else fail "started again: Answering ($(agent_row))"; fi

	# The hand edit on the VPS: the agent's server goes from nginx.conf, and nginx reloads.
	conf_sum=$(sha256 <"$EDGE_DIR/nginx/nginx.conf")
	vps_sh 'cd hearthgate && awk '\''/# Agent whoami\./ {skip=1} skip && /^\t}$/ {skip=0; next} !skip'\'' nginx/nginx.conf >nginx/.edit && cat nginx/.edit >nginx/nginx.conf && rm nginx/.edit && docker compose exec -T nginx nginx -s reload' >/dev/null 2>&1 || true
	if ! grep -q '# Agent whoami' "$EDGE_DIR/nginx/nginx.conf" && [ "$(sha256 <"$EDGE_DIR/nginx/nginx.conf")" != "$conf_sum" ]; then pass "a hand edit on the VPS takes the agent's server out of nginx.conf"; else fail "a hand edit on the VPS takes the agent's server out of nginx.conf"; fi
	if agent_wait 120 'Not on the edge'; then pass "the edge lacks its server: Not on the edge"; else fail "the edge lacks its server: Not on the edge ($(agent_row))"; fi

	# The edge poll sees the edit: "Ask the edge" runs over SSH and asks for a poll after it.
	rc=$(op_post /edge /edge/status)
	if [ "$rc" = 303 ] && ui_wait 120 /edge 'changed on the VPS'; then pass "the Edge page shows the drift"; else fail "the Edge page shows the drift ($rc)"; fi
	says "it names nginx/nginx.conf" "nginx/nginx.conf" "$(ui_text /edge | grep -o 'changed on the VPS.\{0,100\}' || true)"
	rc=$(op_post /edge /edge/push --data-urlencode update=1)
	if [ "$rc" = 303 ]; then pass "Update the edge to match starts"; else fail "Update the edge to match starts ($rc)"; fi
	ok=0
	for _ in $(seq 1 30); do
		[ "$(sha256 <"$EDGE_DIR/nginx/nginx.conf")" = "$conf_sum" ] && { ok=1; break; }
		sleep 2
	done
	if [ "$ok" = 1 ]; then pass "the edge's nginx.conf is Hearthgate's again, byte for byte"; else fail "the edge's nginx.conf is Hearthgate's again"; fi
	if agent_wait 120 'Answering'; then pass "after the repair the agent answers again"; else fail "after the repair the agent answers again ($(agent_row))"; fi
	gone=0
	for _ in $(seq 1 30); do
		grep -q 'changed on the VPS' <<<"$(ui_get /edge)" || { gone=1; break; }
		sleep 2
	done
	if [ "$gone" = 1 ]; then pass "the drift notice is gone"; else fail "the drift notice is gone"; fi

	# The edge answers with an older hash. After the update the page doesn't
	# offer it again while the last probe is still from before.
	vps_sh 'cd hearthgate && sed "s/files=sha256:[0-9a-f]\{64\}/files=sha256:0000/" nginx/nginx.conf >nginx/.edit && cat nginx/.edit >nginx/nginx.conf && rm nginx/.edit && docker compose exec -T nginx nginx -s reload' >/dev/null 2>&1 || true
	if ui_wait 60 /edge 'The edge runs older files'; then pass "an older answer from the edge offers the update"; else fail "an older answer from the edge offers the update"; fi
	rc=$(op_post /edge /edge/push --data-urlencode update=1)
	again=0
	for _ in $(seq 1 30); do
		if grep -q 'edge runs older files' <<<"$(ui_text /edge)"; then again=1; break; fi
		sleep 0.5
	done
	if [ "$rc" = 303 ] && [ "$again" = 0 ] && [ "$(sha256 <"$EDGE_DIR/nginx/nginx.conf")" = "$conf_sum" ]; then pass "once updated, it isn't offered again"; else fail "once updated, it isn't offered again ($rc, again=$again)"; fi
	if ui_wait 30 /edge 'the edge runs the files Hearthgate generated'; then pass "and a new probe confirms the files"; else fail "and a new probe confirms the files"; fi
	# shellcheck disable=SC2086
	if [ "$wg_before" = "$(started $wg_ids)" ]; then pass "still no WireGuard restart"; else fail "still no WireGuard restart"; fi
fi
