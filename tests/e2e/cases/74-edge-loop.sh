# Step 4 (plan C § Step 4, Done when): EDGE_LOOP recreates the edge on the
# VPS (`docker compose up -d --force-recreate` there, as after an update or a
# VPS reboot) EDGE_LOOP times, and each time the new edge WireGuard has a
# handshake with home within 30 s. The test only reads `wg show` on the edge
# while it waits: nothing it does sends traffic through the tunnel, so the
# nudge is Hearthgate's own 45899 probe.
#
# Needs case 70 (SSH_OK=1). EDGE_LOOP defaults to 3.

EDGE_LOOP=${EDGE_LOOP:-3}
echo "== Step 4: EDGE_LOOP=$EDGE_LOOP recreations of the edge, the tunnel back within 30 s each"
if [ "${SSH_OK:-0}" != 1 ]; then
	skip "EDGE_LOOP (needs case 70's SSH-installed edge)"
else
	for i in $(seq 1 "$EDGE_LOOP"); do
		old_id=$(edge ps -q wireguard)
		if ! vps_sh 'cd hearthgate && docker compose up -d --force-recreate' >/dev/null 2>&1; then
			fail "recreation $i: docker compose up -d --force-recreate on the VPS"
			continue
		fi
		t0=$(date +%s)
		new_id=$(edge ps -q wireguard)
		back=""
		while [ $(( $(date +%s) - t0 )) -le 30 ]; do
			hs=$(edge_hs)
			if [ "${hs:-0}" -gt 0 ] 2>/dev/null; then back=$(( $(date +%s) - t0 )); break; fi
			sleep 1
		done
		if [ -n "$new_id" ] && [ "$new_id" != "$old_id" ] && [ -n "$back" ]; then
			pass "recreation $i: a new edge WireGuard has home's handshake after ${back} s"
		else
			fail "recreation $i: the tunnel is back within 30 s (old $old_id, new $new_id, after ${back:-more than 30} s)"
		fi
	done
	if ce2_fetch_ok app.e2e.test 30; then pass "after the loop app.e2e.test answers through the edge"; else fail "after the loop app.e2e.test answers through the edge"; fi
fi
