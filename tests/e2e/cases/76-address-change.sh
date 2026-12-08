# Step 4 (plan C § Step 4, Done when): a changed VPS address. The VPS moves
# from $VPS_IP_A to $VPS_IP_B under the same name: e2e-vps is reconnected to
# hearthgate-mgmt with the new IP and the alias $VPS_NAME, so the old address
# is gone and the name Hearthgate was given resolves to the new one, as when
# a provider gives a VPS a new IP behind its DNS name. Home WireGuard keeps
# sending to the old IP, the 45899 probe times out, and Hearthgate rewrites
# home's wg0.conf with the new IP and tells the user to run
# `docker compose restart wireguard`; after it the tunnel returns.
#
# Needs case 70 (SSH_OK=1). Leaves the VPS at $VPS_IP_B.

echo "== Step 4: the VPS's address changes behind its name"
if [ "${SSH_OK:-0}" != 1 ]; then
	skip "a changed VPS address (needs case 70's SSH-installed edge)"
else
	moved="address changed from $VPS_IP_A to $VPS_IP_B"
	docker network disconnect hearthgate-mgmt "$VPS" >/dev/null 2>&1 || true
	docker network connect --ip "$VPS_IP_B" --alias "$VPS_NAME" hearthgate-mgmt "$VPS" >/dev/null 2>&1 || true
	ip_now=$(docker inspect -f '{{(index .NetworkSettings.Networks "hearthgate-mgmt").IPAddress}}' "$VPS" 2>/dev/null || true)
	if [ "$ip_now" = "$VPS_IP_B" ]; then pass "the VPS moved to $VPS_IP_B under $VPS_NAME"; else fail "the VPS moved to $VPS_IP_B (it is at '$ip_now')"; fi

	if ui_wait 180 / "$moved"; then pass "the Dashboard says the VPS's $moved"; else fail "the Dashboard says the VPS's $moved"; ui_text / | grep -o 'Tunnel.\{0,250\}' | head -2 || true; fi
	# CY6: the 400 characters after the message, cut in bash: BSD grep caps \{n,m\} at 255.
	dash=$(ui_text /)
	case $dash in *"$moved"*) dash=${dash#*"$moved"}; dash=${dash:0:400} ;; *) dash="" ;; esac
	says "it names docker compose restart wireguard" "docker compose restart wireguard" "$dash"
	if vol_cat "$HOME_VOL_WG" wg0.conf 2>/dev/null | grep -q "^Endpoint *= *$VPS_IP_B:51820"; then pass "home's wg0.conf now has Endpoint $VPS_IP_B:51820"; else fail "home's wg0.conf now has the new Endpoint"; vol_cat "$HOME_VOL_WG" wg0.conf 2>/dev/null | grep -i endpoint || true; fi

	hs_before=$(edge_hs)
	home restart wireguard >/dev/null 2>&1 || true
	back=0
	for _ in $(seq 1 30); do
		hs=$(edge_hs)
		[ "${hs:-0}" -gt "${hs_before:-0}" ] 2>/dev/null && { back=1; break; }
		sleep 2
	done
	if [ "$back" = 1 ]; then pass "after docker compose restart wireguard home has a new handshake through $VPS_IP_B"; else fail "after docker compose restart wireguard the tunnel returns"; fi
	if ce2_fetch_ok app.e2e.test 60; then pass "app.e2e.test answers again"; else fail "app.e2e.test answers again"; fi
	gone=0
	for _ in $(seq 1 30); do
		grep -q "$moved" <<<"$(ui_text /)" || { gone=1; break; }
		sleep 2
	done
	if [ "$gone" = 1 ]; then pass "the Dashboard drops the notice once the tunnel is back"; else fail "the Dashboard drops the notice once the tunnel is back"; fi
fi
