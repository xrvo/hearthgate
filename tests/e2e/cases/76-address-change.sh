# Changed VPS address: the VPS moves
# from $VPS_IP_A to $VPS_IP_B under the same name: e2e-vps is reconnected to
# hearthgate-mgmt with the new IP and the alias $VPS_NAME, so the old address
# is gone and the name Hearthgate was given resolves to the new one, as when
# a provider gives a VPS a new IP behind its DNS name. Home WireGuard keeps
# sending to the old IP, the 45899 probe times out, and Hearthgate rewrites
# home's wg0.conf with the new IP and says so; home's WireGuard picks it up by
# itself in place (wg syncconf, no container restart) and the tunnel returns,
# with nothing for the user to run.
#
# Needs case 70 (SSH_OK=1). Leaves the VPS at $VPS_IP_B.

echo "== Step 4: the VPS's address changes behind its name"
if [ "${SSH_OK:-0}" != 1 ]; then
	skip "a changed VPS address (needs case 70's SSH-installed edge)"
else
	moved="address changed from $VPS_IP_A to $VPS_IP_B"
	hs_before=$(edge_hs)
	home_wg=$(home ps -q wireguard 2>/dev/null || true)
	wg_started=$(started "$home_wg" || true)
	docker network disconnect hearthgate-mgmt "$VPS" >/dev/null 2>&1 || true
	docker network connect --ip "$VPS_IP_B" --alias "$VPS_NAME" hearthgate-mgmt "$VPS" >/dev/null 2>&1 || true
	ip_now=$(docker inspect -f '{{(index .NetworkSettings.Networks "hearthgate-mgmt").IPAddress}}' "$VPS" 2>/dev/null || true)
	if [ "$ip_now" = "$VPS_IP_B" ]; then pass "the VPS moved to $VPS_IP_B under $VPS_NAME"; else fail "the VPS moved to $VPS_IP_B (it is at '$ip_now')"; fi

	# Home's WireGuard takes the new address within seconds, which ends the
	# notice at the next probe (10 s): look every second.
	dash=""
	for _ in $(seq 1 180); do
		d=$(ui_text /)
		case $d in *"$moved"*) dash=$d; break ;; esac
		sleep 1
	done
	if [ -n "$dash" ]; then pass "the Dashboard says the VPS's $moved"; else fail "the Dashboard says the VPS's $moved"; ui_text / | grep -o 'Tunnel.\{0,250\}' | head -2 || true; fi
	# The 400 characters after the message, cut in bash: BSD grep caps \{n,m\} at 255.
	dash=${dash#*"$moved"}; dash=${dash:0:400}
	says "it says home WireGuard picks the new address up by itself" "picks up by itself" "$dash"
	refuse "it asks for no restart of home's WireGuard" grep -qF "restart wireguard" <<<"$dash"
	if vol_cat "$HOME_VOL_WG" wg0.conf 2>/dev/null | grep -q "^Endpoint *= *$VPS_IP_B:51820"; then pass "home's wg0.conf now has Endpoint $VPS_IP_B:51820"; else fail "home's wg0.conf now has the new Endpoint"; vol_cat "$HOME_VOL_WG" wg0.conf 2>/dev/null | grep -i endpoint || true; fi

	# A new handshake, with no restart run: the watcher's in-place apply (a few seconds), then the next probe.
	back=0
	for _ in $(seq 1 45); do
		hs=$(edge_hs)
		[ "${hs:-0}" -gt "${hs_before:-0}" ] 2>/dev/null && { back=1; break; }
		sleep 2
	done
	if [ "$back" = 1 ]; then pass "home has a new handshake through $VPS_IP_B by itself"; else fail "the tunnel returns by itself through $VPS_IP_B"; home logs --tail 10 wireguard 2>&1 || true; fi
	# In place: wg syncconf on the running wg0, the same container, the peer now at the new address.
	wg_log=$(docker logs "$home_wg" 2>&1 || true)
	if [ -n "$home_wg" ] && [ "$(started "$home_wg")" = "$wg_started" ] && grep -q 'applied its keys and peer to wg0 in place' <<<"$wg_log"; then
		pass "home's WireGuard applied the new wg0.conf in place (wg syncconf), with no container restart"
	else
		fail "home's WireGuard applied the new wg0.conf in place, with no container restart ('$wg_started' -> '$(started "$home_wg")')"
		grep hearthgate-watch <<<"$wg_log" | tail -5 || true
	fi
	if grep -q "$VPS_IP_B:51820" <<<"$(home exec -T wireguard wg show wg0 endpoints 2>/dev/null || true)"; then pass "home's wg0 peer is at $VPS_IP_B:51820"; else fail "home's wg0 peer is at $VPS_IP_B:51820"; fi
	if ce2_fetch_ok app.e2e.test 60; then pass "app.e2e.test answers again"; else fail "app.e2e.test answers again"; fi
	gone=0
	for _ in $(seq 1 30); do
		grep -q "$moved" <<<"$(ui_text /)" || { gone=1; break; }
		sleep 2
	done
	if [ "$gone" = 1 ]; then pass "the Dashboard drops the notice once the tunnel is back"; else fail "the Dashboard drops the notice once the tunnel is back"; fi
fi
