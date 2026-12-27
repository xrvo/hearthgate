# The Edge page's operations and the edit flows, driven through the UI as a
# user would, each checked by what it does on the stand-in VPS or at home:
#   - Edge page over SSH: read a container's logs, Restart (both edge
#     containers restart, the web path answers again), Stop the edge (only
#     from its confirmation; the web path goes) and Start the edge (it comes
#     back), another Hearthgate's ID and files on the VPS and Take over the
#     edge, follow the logs and stop following.
#   - SSH access: the VPS gets a new host key, so SSH actions fail; the user
#     turns SSH access off (SSH actions are refused while off), sets it up
#     again, tests, sees the new key, trusts it (known_hosts holds the new
#     key), tests again, and turns SSH access on (SSH actions work again).
#   - Undo the last change and Discard these changes put hearthgate.yml back
#     byte for byte.
#   - An agent's target and a hostname's target are edited (to e2e-alt, a
#     whoami on both hearthgate-dmz and hearthgate-edge, removed at the end),
#     then both are removed, then added back, each time applied: the edge's
#     nginx.conf and what answers through the edge follow.
#   - What the edge counts: data fetched through it shows on the Edge page and
#     in the monthly allowance.
#   - Requests per hostname: turned on, requests through the edge are counted
#     on the hostname's page and the Dashboard, no log holds who asked or for
#     what, Hearthgate's probes aren't in it; turned off, Caddy logs none.
#   - Settings: monitoring saved and restored, the history reset, other
#     sessions signed out, the update check turned on and off, and the
#     support bundle downloaded and searched for the install's secrets.
#
# Needs case 70 (SSH_OK=1) and case 72's agent. Leaves what 74-80 expect: the
# edge running, SSH on with the VPS's (new) host key pinned, app.e2e.test ->
# e2e-app:80 and the agent whoami -> e2e-agent:80 on port 45800, both applied,
# the monitoring settings and the update check as they were (the history
# emptied).

echo "== The Edge page's operations, SSH access, and the edit flows"
if [ "${SSH_OK:-0}" != 1 ] || [ "$(docker inspect -f '{{.State.Running}}' e2e-agent 2>/dev/null)" != true ]; then
	skip "the Edge page's operations and the edit flows (needs case 70's SSH-installed edge and case 72's agent)"
else
	# op_wait [seconds]: until the operation on /ops ends; prints
	# ok, fail, or running when it didn't end in time.
	op_wait() {
		local html _
		for _ in $(seq 1 "$(( ${1:-120} / 2 ))"); do
			html=$(ui_get /ops)
			case $html in
			*'class="op op-ok"'*) echo ok; return 0 ;;
			*'class="op op-fail"'*) echo fail; return 0 ;;
			esac
			sleep 2
		done
		echo running
	}
	# op_run <page> <action> [curl args]: op_post, then op_wait; prints "<status> <how it ended>".
	op_run() {
		local rc
		rc=$(op_post "$@")
		if [ "$rc" = 303 ]; then echo "$rc $(op_wait 180)"; else echo "$rc -"; fi
	}
	# edge_running: the edge's running services, sorted, on one line.
	edge_running() { edge ps --services --status running 2>/dev/null | grep . | sort | tr '\n' ' ' || true; }
	# served_by <host>: the Hostname whoami answers with for host through the edge's 443.
	served_by() { curl -sk --max-time 5 --resolve "$1:443:127.0.0.1" "https://$1/" 2>/dev/null | sed -n 's/^Hostname: *//p' | tr -d '\r' || true; }
	# served_wait <seconds> <host> <hostname|"">: until served_by prints it ("" for nothing answering).
	served_wait() {
		local _
		for _ in $(seq 1 "$(( $1 / 2 ))"); do
			[ "$(served_by "$2")" = "$3" ] && return 0
			sleep 2
		done
		return 1
	}
	# hub_by: the Hostname the agent at gateway:45800 answers a hub on mgmt with.
	hub_by() { docker run --rm --network hearthgate-mgmt "$ALPINE" wget -qO- -T 8 http://gateway:45800/ 2>/dev/null | sed -n 's/^Hostname: *//p' | tr -d '\r' || true; }
	# logs_shown <text> <service>: one of the service's last log lines on the
	# VPS (docker compose logs there) is in the text.
	logs_shown() {
		local line
		while IFS= read -r line; do
			line=$(tr -s ' \t' '  ' <<<"$line" | sed 's/ *$//')
			[ "${#line}" -ge 12 ] && grep -qF -- "$line" <<<"$1" && return 0
		done < <(vps_sh "cd hearthgate && docker compose logs --no-color --tail 8 $2" 2>/dev/null)
		return 1
	}
	cfg_sum() { vol_sum "${HOME_PROJECT}_hearthgate" hearthgate.yml; }
	nginx_conf() { cat "$EDGE_DIR/nginx/nginx.conf" 2>/dev/null || true; }
	# apply: Apply what Review shows, then wait for it to end; prints "303
	# sent" when it sent the edge its files. Its public endpoints check
	# fails here whatever is applied: the stand-in VPS forwards only
	# WireGuard, and the edge's 443 is on this host, not at the VPS's address.
	apply() {
		local review rc
		review=$(ui_get /changes)
		rc=$(ui_post /changes /apply --data-urlencode "hash=$(ui_field "$review" hash)")
		[ "$rc" = 303 ] && [ "$(op_wait 240)" != running ] && grep -q 'Update the edge done' <<<"$(ui_text /ops)" && rc="$rc sent"
		echo "$rc"
	}

	echo "-- Logs, Restart, Stop and Start, Follow"
	out=$(op_run /edge /edge/logs --data-urlencode service=wireguard)
	shown=$(page /edge)
	if [ "$out" = "303 ok" ] && grep -q 'lines of the wireguard container' <<<"$shown" && logs_shown "$shown" wireguard; then
		pass "Logs: wireguard shows the edge WireGuard's latest log lines from the VPS"
	else
		fail "Logs: wireguard shows the edge WireGuard's latest log lines ($out)"
		rest=${shown#*Logs}; echo "${rest:0:300}"
	fi
	out=$(ui_post_loc /edge /edge/logs --data-urlencode service=sshd)
	if [[ "$out" == "303 "*msg=no-service* ]]; then pass "Logs refuses a service the edge doesn't run"; else fail "Logs refuses a service the edge doesn't run ($out)"; fi

	ids=$(edge ps -q 2>/dev/null | tr '\n' ' ')
	# shellcheck disable=SC2086
	before=$(started $ids)
	out=$(op_run /edge /edge/restart)
	# shellcheck disable=SC2086
	after=$(started $ids)
	moved=$(( $(comm -13 <(echo "$before") <(echo "$after") | wc -l) ))
	if [ "$out" = "303 ok" ] && [ "$moved" -eq 2 ] && [ "$(edge_running)" = "nginx wireguard " ]; then
		pass "Restart restarts both edge containers on the VPS"
	else
		fail "Restart restarts both edge containers on the VPS ($out; $before -> $after)"
	fi
	if ce2_fetch_ok app.e2e.test 90; then pass "after Restart app.e2e.test answers through the edge again"; else fail "after Restart app.e2e.test answers through the edge again"; fi

	loc=$(ui_post_loc /edge /edge/down | cut -d' ' -f2)
	if [[ "$loc" == *confirm=stop* ]] && [ "$(edge_running)" = "nginx wireguard " ]; then pass "Stop the edge without its confirmation only asks for it: the edge still runs"; else fail "Stop the edge without its confirmation only asks for it ($loc, running: $(edge_running))"; fi
	says "the confirmation names the hostname that goes offline" "app.e2e.test" "$(ui_text '/edge?confirm=stop' | grep -o 'Every published hostname goes offline.\{0,60\}' || true)"
	out=$(op_run '/edge?confirm=stop' /edge/down --data-urlencode confirm=stop)
	if [ "$out" = "303 ok" ] && [ "$(edge_running)" = "" ] && [ -n "$(edge ps -aq 2>/dev/null)" ]; then pass "Stop the edge stops both containers on the VPS, deleting none"; else fail "Stop the edge stops both containers on the VPS ($out, running: $(edge_running))"; fi
	if served_wait 30 app.e2e.test ""; then pass "with the edge stopped app.e2e.test no longer answers"; else fail "with the edge stopped app.e2e.test no longer answers"; fi
	if ui_wait 60 /edge 'action="/edge/up"'; then pass "the Edge page offers Start the edge"; else fail "the Edge page offers Start the edge"; fi
	out=$(op_run /edge /edge/up)
	if [ "$out" = "303 ok" ] && [ "$(edge_running)" = "nginx wireguard " ]; then pass "Start the edge starts both containers on the VPS"; else fail "Start the edge starts both containers on the VPS ($out, running: $(edge_running))"; fi
	if wait_handshake 60 && ce2_fetch_ok app.e2e.test 90; then pass "after Start the edge the tunnel is up and app.e2e.test answers again"; else fail "after Start the edge app.e2e.test answers again"; fi

	echo "-- Another Hearthgate takes the edge, and this one takes it back"
	own=$(vps_sh "cat hearthgate/.hearthgate-owner" 2>/dev/null | tr -d '\r\n')
	other=SHA256:AAAAg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8
	vps_sh "cd hearthgate && echo $other > .hearthgate-owner && echo '# the other one' >> nginx/nginx.conf" >/dev/null 2>&1 || true
	op_run /edge /edge/status >/dev/null
	if ui_wait 60 /edge 'Another Hearthgate has the edge'; then pass "the Edge page says that another Hearthgate has the edge"; else fail "the Edge page says that another Hearthgate has the edge"; fi
	shown=$(page /edge)
	if ! grep -q 'Update the edge to match' <<<"$shown"; then pass "it doesn't offer Update the edge to match, which would stop"; else fail "it doesn't offer Update the edge to match"; fi
	out=$(op_run /edge /edge/push --data-urlencode update=1)
	if [ "$out" = "303 fail" ] && [ "$(vps_sh "cat hearthgate/.hearthgate-owner" 2>/dev/null | tr -d '\r\n')" = "$other" ]; then pass "an update that doesn't name the other Hearthgate changes nothing"; else fail "an update that doesn't name the other Hearthgate changes nothing ($out)"; fi
	out=$(op_run /edge /edge/push --data-urlencode update=1 --data-urlencode "takeover=$(ui_field /edge takeover)")
	if [ "$out" = "303 ok" ] && [ -n "$own" ] && [ "$(vps_sh "cat hearthgate/.hearthgate-owner" 2>/dev/null | tr -d '\r\n')" = "$own" ] && ! nginx_conf | grep -q 'the other one'; then pass "Take over the edge puts this Hearthgate's files and ID back"; else fail "Take over the edge puts this Hearthgate's files and ID back ($out)"; fi
	if ui_wait 60 /edge 'the edge has the configuration generated at home' && ! grep -qE 'Another Hearthgate has the edge|The edge differs from' <<<"$(ui_get /edge)"; then pass "the page follows by itself: no notice, and the status agrees"; else fail "the page follows by itself"; fi
	if ce2_fetch_ok app.e2e.test 90; then pass "after the takeover app.e2e.test answers"; else fail "after the takeover app.e2e.test answers"; fi

	rc=$(ui_post /edge /edge/follow --data-urlencode service=nginx)
	if [ "$rc" = 303 ] && ui_wait 60 /edge 'Following the nginx container' && ui_wait 60 /edge 'class="term follow"'; then pass "Follow nginx: the Edge page follows the nginx container's log"; else fail "Follow nginx: the Edge page follows the nginx container's log ($rc)"; fi
	shown=$(page /edge)
	shown=${shown#*Following the nginx container}
	if logs_shown "${shown%%Output from the VPS*}" nginx; then pass "the followed lines are edge nginx's latest log lines on the VPS"; else fail "the followed lines are edge nginx's latest log lines on the VPS"; echo "${shown:0:300}"; fi
	rc=$(ui_post /edge /edge/follow/stop)
	gone=0
	for _ in $(seq 1 15); do
		grep -q 'Following the nginx container' <<<"$(ui_get /edge)" || { gone=1; break; }
		sleep 2
	done
	if [ "$rc" = 303 ] && [ "$gone" = 1 ]; then pass "Stop following ends it"; else fail "Stop following ends it ($rc)"; fi

	echo "-- A new host key on the VPS; SSH access off, set up again, trusted, on"
	known_before=$(vol_cat "${HOME_PROJECT}_hearthgate" known_hosts 2>/dev/null || true)
	fp_old=$(docker exec "$VPS" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $2}' || true)
	# A reinstalled VPS: new host keys, sshd (pid 1) re-reads them on SIGHUP,
	# and the open sessions end, Hearthgate's shared connection with them.
	docker exec "$VPS" sh -c 'rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub && ssh-keygen -A >/dev/null && kill -HUP 1 && pkill sshd-session' >/dev/null 2>&1 || true
	sleep 2
	fp_new=$(docker exec "$VPS" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $2}' || true)
	if [ -n "$fp_new" ] && [ "$fp_new" != "$fp_old" ] && docker exec "$VPS" sh -c 'nc -z -w 3 127.0.0.1 22' >/dev/null 2>&1; then
		pass "the stand-in VPS has a new host key ($fp_new) and sshd answers"
	else
		fail "the stand-in VPS has a new host key and sshd answers ($fp_old -> $fp_new)"
	fi
	out=$(op_run /edge /edge/status)
	if [ "$out" = "303 fail" ] && grep -qi 'host key' <<<"$(ui_text /ops)"; then pass "Ask the edge now fails on the changed host key"; else fail "Ask the edge now fails on the changed host key ($out)"; ui_text /ops | tail -c 400; fi

	rc=$(ui_post /edge /edge/ssh/off)
	cfg_yml=$(vol_cat "${HOME_PROJECT}_hearthgate" hearthgate.yml 2>/dev/null || true)
	if [ "$rc" = 303 ] && ! grep -qE '^[[:space:]]+ssh:' <<<"$cfg_yml" && grep -q 'action="/edge/ssh/setup"' <<<"$(ui_get /edge)"; then pass "Turn off SSH access removes edge.ssh, and the Edge page locks Remote control"; else fail "Turn off SSH access removes edge.ssh ($rc)"; grep -A5 '^edge:' <<<"$cfg_yml" || true; fi
	ids=$(edge ps -q 2>/dev/null | tr '\n' ' ')
	# shellcheck disable=SC2086
	before=$(started $ids)
	r1=$(ui_post /edge /edge/restart)
	r2=$(ui_post /edge /edge/logs --data-urlencode service=nginx)
	r3=$(ui_post /edge /edge/follow --data-urlencode service=nginx)
	r4=$(ui_post /edge /edge/ssh/off)
	# shellcheck disable=SC2086
	if [ "$r1 $r2 $r3 $r4" = "409 409 409 409" ] && [ "$before" = "$(started $ids)" ]; then pass "while SSH access is off Restart, Logs, Follow and Turn off are refused (409), and nothing restarted"; else fail "while SSH access is off the SSH actions are refused ($r1 $r2 $r3 $r4)"; fi
	if [ "$(vol_cat "${HOME_PROJECT}_hearthgate" known_hosts 2>/dev/null)" = "$known_before" ]; then pass "turning SSH off keeps known_hosts"; else fail "turning SSH off keeps known_hosts"; fi

	rc=$(ui_post /edge /edge/ssh/setup)
	setup='/edge?setup=1&user=hearthgate'
	html=$(ui_get "$setup")
	if [ "$rc" = 303 ] && grep -q 'action="/edge/ssh/test"' <<<"$html"; then pass "Set up SSH access opens the setup with the key it already has"; else fail "Set up SSH access opens the setup ($rc)"; fi
	ssh_test_edge() {
		local h
		h=$(ui_get "$setup")
		op_run "$setup" /edge/ssh/test --data-urlencode "user=$(ui_field "<${h#*action=\"/edge/ssh/test\"}" user)" \
			--data-urlencode "host=$(ui_field "<${h#*action=\"/edge/ssh/test\"}" host)" --data-urlencode "port=$(ui_field "<${h#*action=\"/edge/ssh/test\"}" port)"
	}
	out=$(ssh_test_edge)
	shown=$(page /edge?setup=1)
	if [ "$out" = "303 ok" ] && grep -q 'A different host key from hearthgate@' <<<"$shown"; then pass "Test connection stops at a different host key, unsigned in"; else fail "Test connection stops at a different host key ($out)"; rest=${shown#*Remote control}; echo "${rest:0:400}"; fi
	says "it shows the new fingerprint ssh-keygen -lf prints on the VPS" "${fp_new:-no fingerprint}" "$shown"
	says "it names the key it would replace" "${fp_old:-no fingerprint}" "$(grep -o 'It would replace.\{0,200\}' <<<"$shown" || true)"
	html=$(ui_get /edge?setup=1)
	rc=$(ui_post /edge?setup=1 /edge/ssh/trust --data-urlencode "test=$(ui_field "<${html#*action=\"/edge/ssh/trust\"}" test)")
	new_pub=$(docker exec "$VPS" cut -d' ' -f2 /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null || true)
	known=$(vol_cat "${HOME_PROJECT}_hearthgate" known_hosts 2>/dev/null || true)
	if [ "$rc" = 303 ] && [ -n "$new_pub" ] && grep -qF -- "$new_pub" <<<"$known" && grep -q "$VPS_NAME" <<<"$known"; then pass "It matches: trust it pins the new host key for $VPS_NAME in known_hosts"; else fail "trusting pins the new host key in known_hosts ($rc)"; fi
	old_pub=$(awk '/ssh-ed25519/ {print $3; exit}' <<<"$known_before")
	if [ -n "$old_pub" ] && ! grep -qF -- "$old_pub" <<<"$known"; then pass "the old host key is no longer trusted"; else fail "the old host key is no longer trusted"; fi
	out=$(ssh_test_edge)
	if [ "$out" = "303 ok" ] && ui_wait 10 /edge?setup=1 'Connected as hearthgate@'; then pass "Test again signs in with the new key and finds Docker"; else fail "Test again signs in with the new key ($out)"; ui_text /ops | tail -c 300; fi
	rc=$(ui_post /edge?setup=1 /edge/ssh/on)
	cfg_yml=$(vol_cat "${HOME_PROJECT}_hearthgate" hearthgate.yml 2>/dev/null || true)
	if [ "$rc" = 303 ] && grep -qE '^[[:space:]]*user:[[:space:]]*hearthgate$' <<<"$cfg_yml"; then pass "Turn on SSH access writes edge.ssh again"; else fail "Turn on SSH access writes edge.ssh again ($rc)"; fi
	out=$(op_run /edge /edge/status)
	if [ "$out" = "303 ok" ]; then pass "Ask the edge works again over SSH"; else fail "Ask the edge works again over SSH ($out)"; ui_text /ops | tail -c 400; fi
	if ui_wait 20 /changes 'Nothing to apply'; then pass "turning SSH access off and on leaves nothing to apply"; else fail "turning SSH access off and on leaves nothing to apply"; fi

	echo "-- Undo and Discard"
	docker rm -f e2e-alt >/dev/null 2>&1 || true
	docker run -d --name e2e-alt --network hearthgate-dmz "$WHOAMI" >/dev/null
	docker network connect hearthgate-edge e2e-alt >/dev/null
	alt=$(docker inspect -f '{{.Config.Hostname}}' e2e-alt)
	agent=$(docker inspect -f '{{.Config.Hostname}}' e2e-agent)
	app=$(docker inspect -f '{{.Config.Hostname}}' e2e-app)
	edit_agent() { ui_post "/agents/edit?name=whoami" /agents/edit --data-urlencode name=whoami --data-urlencode new-name=whoami --data-urlencode "target=$1" --data-urlencode port=45800; }
	edit_host() { ui_post "/hostnames/edit?name=app.e2e.test" /hostnames/edit --data-urlencode hostname=app.e2e.test --data-urlencode new-hostname=app.e2e.test --data-urlencode "target=$1"; }
	# revert <action>: the Undo or Discard button on Changes, with its own hash.
	revert() {
		local h
		h=$(ui_get /changes)
		ui_post_loc /changes "$1" --data-urlencode "config-hash=$(ui_field "<${h#*action=\"$1\"}" config-hash)" --data-urlencode back=/changes
	}
	sum0=$(cfg_sum)
	r1=$(edit_agent e2e-alt:80)
	sum1=$(cfg_sum)
	r2=$(edit_host e2e-alt:80)
	sum2=$(cfg_sum)
	if [ "$r1 $r2" = "303 303" ] && [ "$sum0" != "$sum1" ] && [ "$sum1" != "$sum2" ] && ui_wait 10 /changes 'action="/config/undo"'; then pass "two edits are pending, with Undo on Changes"; else fail "two edits are pending, with Undo on Changes ($r1 $r2)"; fi
	out=$(revert /config/undo)
	if [ "$out" = "303 /changes" ] && [ "$(cfg_sum)" = "$sum1" ]; then pass "Undo the last change puts hearthgate.yml back as it was before it, byte for byte"; else fail "Undo the last change puts hearthgate.yml back ($out)"; fi
	r3=$(edit_host e2e-alt:80)
	out=$(revert /config/discard)
	if [ "$r3" = 303 ] && [ "$out" = "303 /changes" ] && [ "$(cfg_sum)" = "$sum0" ] && ui_wait 10 /changes 'Nothing to apply'; then pass "Undo all puts hearthgate.yml back as last applied: nothing to apply"; else fail "Undo all puts hearthgate.yml back as last applied ($r3 $out)"; fi

	echo "-- Edit, remove and add back an agent and a hostname, each applied"
	r1=$(edit_agent e2e-alt:80)
	r2=$(edit_host e2e-alt:80)
	out=$(apply)
	if [ "$r1 $r2 $out" = "303 303 303 sent" ]; then pass "the agent's and the hostname's new targets are applied"; else fail "the agent's and the hostname's new targets are applied ($r1 $r2 $out)"; ui_text /ops | tail -c 400; fi
	conf=$(nginx_conf)
	if grep -q 'e2e-alt:80' <<<"$conf" && ! grep -q 'e2e-agent:80' <<<"$conf"; then pass "the edge's nginx.conf relays the agent to e2e-alt:80 now"; else fail "the edge's nginx.conf relays the agent to e2e-alt:80 now"; grep -n 'e2e-' <<<"$conf" || true; fi
	if [ "$(hub_by)" = "$alt" ]; then pass "a hub at gateway:45800 reaches e2e-alt"; else fail "a hub at gateway:45800 reaches e2e-alt (got '$(hub_by)')"; fi
	if served_wait 60 app.e2e.test "$alt"; then pass "app.e2e.test is served by e2e-alt through the edge"; else fail "app.e2e.test is served by e2e-alt through the edge (got '$(served_by app.e2e.test)')"; fi

	r1=$(ui_post /agents /agents/remove --data-urlencode name=whoami)
	r2=$(ui_post /hostnames /hostnames/remove --data-urlencode hostname=app.e2e.test)
	out=$(apply)
	if [ "$r1 $r2 $out" = "303 303 303 sent" ]; then pass "removing the agent and the hostname is applied"; else fail "removing the agent and the hostname is applied ($r1 $r2 $out)"; ui_text /ops | tail -c 400; fi
	if ! grep -q '# Agent whoami' <<<"$(nginx_conf)"; then pass "the edge's nginx.conf has no server for the agent"; else fail "the edge's nginx.conf has no server for the agent"; fi
	if [ -z "$(hub_by)" ]; then pass "a hub at gateway:45800 reaches nothing"; else fail "a hub at gateway:45800 reaches nothing"; fi
	if served_wait 60 app.e2e.test ""; then pass "app.e2e.test no longer answers through the edge"; else fail "app.e2e.test no longer answers through the edge (served by '$(served_by app.e2e.test)')"; fi

	r1=$(ui_post /agents/new /agents/add --data-urlencode name=whoami --data-urlencode target=e2e-agent:80 --data-urlencode port=45800)
	r2=$(ui_post /hostnames/new /hostnames/add --data-urlencode hostname=app.e2e.test --data-urlencode target=e2e-app:80)
	out=$(apply)
	if [ "$r1 $r2 $out" = "303 303 303 sent" ]; then pass "adding them back as they were is applied"; else fail "adding them back as they were is applied ($r1 $r2 $out)"; ui_text /ops | tail -c 400; fi
	if grep -q 'e2e-agent:80' <<<"$(nginx_conf)" && [ "$(hub_by)" = "$agent" ]; then pass "the agent is back: nginx.conf relays e2e-agent:80, and a hub reaches it"; else fail "the agent is back (hub reached '$(hub_by)')"; fi
	if served_wait 60 app.e2e.test "$app"; then pass "app.e2e.test is served by e2e-app again"; else fail "app.e2e.test is served by e2e-app again (got '$(served_by app.e2e.test)')"; fi
	if ui_wait 20 /changes 'Nothing to apply'; then pass "nothing is pending"; else fail "nothing is pending"; fi
	docker rm -f e2e-alt >/dev/null 2>&1 || true

	echo "-- Settings: monitoring, sessions, the update check, the support bundle"
	mon=$(ui_get /settings/monitoring)
	checked() { { grep -o "name=\"$1\" value=\"[^\"]*\" checked" <<<"$2" | sed 's/.*value="\([^"]*\)".*/\1/'; } || true; }
	p0=$(checked probe "$mon") e0=$(checked edge "$mon") h0=$(checked history "$mon")
	# Choices other than the ones saved.
	p1=5m e1=15m h1=90
	[ "$p0" = 5m ] && p1=1m
	[ "$e0" = 15m ] && e1=5m
	[ "$h0" = 90 ] && h1=30
	rc=$(ui_post /settings/monitoring /settings/monitoring/save --data-urlencode "probe=$p1" --data-urlencode "edge=$e1" --data-urlencode "history=$h1")
	mon=$(ui_get /settings/monitoring)
	mjson=$(vol_cat "${HOME_PROJECT}_hearthgate" monitoring.json 2>/dev/null | tr -d ' \n' || true)
	if [ "$rc" = 303 ] && [ "$(checked probe "$mon") $(checked edge "$mon") $(checked history "$mon")" = "$p1 $e1 $h1" ] && grep -q "\"history_days\":$h1" <<<"$mjson"; then
		pass "Monitoring settings save ($p0 $e0 $h0 -> $p1 $e1 $h1), in monitoring.json"
	else
		fail "Monitoring settings save ($rc; $(checked probe "$mon") $(checked edge "$mon") $(checked history "$mon"); $mjson)"
	fi
	rc=$(ui_post /settings/monitoring /settings/monitoring/save --data-urlencode "probe=$p0" --data-urlencode "edge=$e0" --data-urlencode "history=$h0")
	mon=$(ui_get /settings/monitoring)
	if [ "$rc" = 303 ] && [ "$(checked probe "$mon") $(checked edge "$mon") $(checked history "$mon")" = "$p0 $e0 $h0" ]; then pass "and are saved back as they were"; else fail "monitoring settings are saved back as they were ($rc)"; fi
	rc=$(ui_post /settings/monitoring /settings/monitoring/save --data-urlencode probe=7m --data-urlencode "edge=$e0" --data-urlencode "history=$h0")
	if [ "$rc" = 422 ]; then pass "a choice the page doesn't offer is refused"; else fail "a choice the page doesn't offer is refused ($rc)"; fi

	# What the edge counted: 5 MB fetched through it show up in the Edge
	# page's data to visitors, once, and in what the VPS sent.
	# counted <page> <before> <after>: the bytes of the first "1.2 MB" between
	# the two texts; 0 without one.
	counted() {
		ui_text "$1" | tr -d '\n' | sed -n "s/.*$2 *\([0-9.,]* [kMGT]*B\)$3.*/\1/p" | tr -d , |
			awk 'BEGIN {u["B"]=1; u["kB"]=1e3; u["MB"]=1e6; u["GB"]=1e9; u["TB"]=1e12} {printf "%d", $1*u[$2]; n=1} END {if (!n) print 0}'
	}
	data_out() { counted /edge 'Data to visitors' ' *in 24 hours'; }
	vps_sent() { counted /edge 'The VPS as a whole sent' ' and'; }
	ui_post /settings/monitoring /settings/monitoring/save --data-urlencode "probe=$p0" --data-urlencode edge=1m --data-urlencode "history=$h0" >/dev/null
	rc=$(ui_post /settings/monitoring /settings/monitoring/allowance --data-urlencode amount=1 --data-urlencode unit=GB --data-urlencode counts=sent --data-urlencode day=1)
	for _ in $(seq 1 30); do [ "$(data_out)" -gt 0 ] && break; sleep 2; done
	d0=$(data_out) v0=$(vps_sent)
	got=$(curl -sk --max-time 60 --resolve "app.e2e.test:443:127.0.0.1" "https://app.e2e.test/data?size=5&unit=MB" 2>/dev/null | wc -c)
	d1=$d0
	for _ in $(seq 1 30); do d1=$(data_out); [ $((d1 - d0)) -ge 4900000 ] && break; sleep 2; done
	sleep 15 # two more polls: nothing is counted twice
	d1=$(data_out) v1=$(vps_sent)
	if [ "$got" -ge 5000000 ] && [ "$d0" -gt 0 ] && [ $((d1 - d0)) -ge 4900000 ] && [ $((d1 - d0)) -le 7500000 ]; then pass "$got bytes fetched through the edge add $((d1 - d0)) to its data to visitors"; else fail "data fetched through the edge is counted once (got $got; $d0 -> $d1)"; fi
	if [ "$v0" -gt 0 ] && [ $((v1 - v0)) -ge 4900000 ]; then pass "and $((v1 - v0)) to what the VPS sent"; else fail "the VPS's own total grows with it ($v0 -> $v1)"; fi
	if [ "$rc" = 303 ] && grep -q 'monthly allowance.*of 1 GB sent since' <<<"$(ui_text / | tr -d '\n')"; then pass "the Dashboard shows how much of the monthly allowance is used"; else fail "the Dashboard shows how much of the monthly allowance is used ($rc)"; fi
	ui_post /settings/monitoring /settings/monitoring/allowance --data-urlencode amount= --data-urlencode unit=GB --data-urlencode counts=sent --data-urlencode day=1 >/dev/null
	ui_post /settings/monitoring /settings/monitoring/save --data-urlencode "probe=$p0" --data-urlencode "edge=$e0" --data-urlencode "history=$h0" >/dev/null

	# Requests per hostname.
	host_page="/hostname?name=app.e2e.test"
	req_log() { vol_cat "${HOME_PROJECT}_caddy-logs" requests.log 2>/dev/null || true; }
	requests() { ui_text "$host_page" | tr -d '\n' | sed -n 's/.*Requests *Counted from[^.]*\.[^.]*\. *Requests *\([0-9,]*\) *in 24 hours.*/\1/p' | tr -d ,; }
	visit() { curl -sk --max-time 10 -o /dev/null -A e2e-visitor -H 'Cookie: session=e2e-cookie' -H 'X-Forwarded-For: 198.51.100.77' --resolve app.e2e.test:443:127.0.0.1 "https://app.e2e.test/e2e-page?token=e2e-token" || true; }
	conf0=$(vol_cat "$HOME_VOL_CADDY" caddy.json | sha256)
	if ! grep -q 'requests.log' <<<"$(vol_cat "$HOME_VOL_CADDY" caddy.json)" && [ -z "$(req_log)" ] && ! grep -q 'Counted from Caddy' <<<"$(ui_text "$host_page")"; then pass "requests aren't logged or counted until that is turned on"; else fail "requests aren't logged or counted until that is turned on"; fi
	loc=$(ui_post_loc /settings/monitoring /settings/monitoring/requests --data-urlencode on=yes)
	if [ "$loc" = "303 /settings/monitoring?msg=count-on" ] && ui_wait 20 /changes 'Nothing to apply'; then pass "counting turns on at once, with nothing to apply"; else fail "counting turns on at once ($loc)"; fi
	for _ in $(seq 1 30); do visit; grep -q '"host":"app.e2e.test"' <<<"$(req_log)" && break; sleep 1; done
	sleep 5
	n0=$(requests)
	for _ in $(seq 1 25); do visit; done
	n1=$n0
	for _ in $(seq 1 20); do n1=$(requests); [ "${n1:-0}" -ge $((${n0:-0} + 25)) ] && break; sleep 1; done
	sleep 15 # probes go on: they aren't counted
	n1=$(requests)
	if [ "${n0:-0}" -ge 1 ] && [ "${n1:-0}" = $((${n0:-0} + 25)) ]; then pass "25 requests through the edge add 25 to the hostname's page, and the probes none"; else fail "requests are counted once each, without the probes ('$n0' -> '$n1')"; fi
	if [ "$(req_log | grep -c '"host":"app.e2e.test"')" = "$n1" ]; then pass "as many as Caddy's log has lines"; else fail "as many as Caddy's log has lines ($n1; $(req_log | wc -l) lines)"; fi
	if grep -q 'Requests' <<<"$(ui_text / | tr -d '\n' | grep -o 'Round trip *Requests *Certificate')"; then pass "the Dashboard's table has them too"; else fail "the Dashboard's table has them too"; fi
	# A chunked upload: Caddy logs its transfer encoding in a field of its own.
	curl -sk --max-time 10 -o /dev/null -A e2e-visitor -H 'Transfer-Encoding: chunked' -d e2e-page --resolve app.e2e.test:443:127.0.0.1 https://app.e2e.test/e2e-page || true
	for _ in $(seq 1 20); do [ "$(requests)" = $((${n1:-0} + 1)) ] && break; sleep 1; done
	n2=$(requests)
	if [ "${n2:-0}" = $((${n1:-0} + 1)) ]; then pass "a chunked upload counts as one"; else fail "a chunked upload counts as one ('$n1' -> '$n2')"; fi
	if grep -q '"bytes_read":8,' <<<"$(req_log)" && grep -q 'Received *8 B' <<<"$(ui_text "$host_page" | tr -d '\n')"; then pass "and its 8 bytes as received"; else fail "an upload's bytes are counted"; req_log | tail -1 | cut -c1-300; fi
	# A page only scanners ask for is marked, not named, and served as before.
	scan=$(curl -sk --max-time 10 -A e2e-visitor --resolve app.e2e.test:443:127.0.0.1 'https://app.e2e.test/%2eenv?token=e2e-token' || true)
	for _ in $(seq 1 25); do grep -q '1 asked for pages that only scanners look for' <<<"$(ui_text "$host_page" | tr -d '\n')" && break; sleep 1; done
	if grep -q '^Hostname:' <<<"$scan" && grep -q '1 asked for pages that only scanners look for' <<<"$(ui_text "$host_page" | tr -d '\n')" && [ "$(req_log | grep -c '"scan":"yes"')" = 1 ] && ! grep -q 'env' <<<"$(req_log)"; then pass "a scanner's page is counted as one, without its name"; else fail "a scanner's page is counted as one ($(req_log | tail -1 | cut -c1-300))"; fi
	n2=$(requests)
	logged=$(req_log; docker logs "$(home ps -q caddy)" 2>&1)
	if ! grep -qE 'e2e-(visitor|cookie|page|token)|198\.51\.100\.77' <<<"$logged" && ! grep -qvE '"request":\{"host":"[a-z.0-9]+"\}' <<<"$(req_log)"; then pass "no log has the visitor's address, page, headers or browser"; else fail "no log has the visitor's address, page, headers or browser"; req_log | tail -1 | cut -c1-400; fi
	loc=$(ui_post_loc /settings/monitoring /settings/monitoring/requests --data-urlencode on=no)
	if [ "$loc" = "303 /settings/monitoring?msg=count-off" ] && [ "$(vol_cat "$HOME_VOL_CADDY" caddy.json | sha256)" = "$conf0" ]; then pass "turning it off puts caddy.json back as it was"; else fail "turning it off puts caddy.json back as it was ($loc)"; fi
	sleep 5 # until Caddy has the new file it still logs, and that counts
	served_wait 60 app.e2e.test "$app" || true
	l0=$(req_log | wc -l)
	visit
	sleep 2
	if [ "$(req_log | wc -l)" = "$l0" ] && [ "$(requests)" = "$n2" ]; then pass "and Caddy logs no more requests; the counted ones stay on the page"; else fail "Caddy logs no more requests ($l0 -> $(req_log | wc -l); page '$n2' -> '$(requests)')"; fi

	acts=$(ui_text /activity)
	loc=$(ui_post_loc /settings/monitoring/reset /settings/monitoring/reset | cut -d' ' -f2)
	# Activity keeps changing on its own (new monitoring events, relative
	# times), so check the history wasn't emptied rather than the text unchanged.
	if [[ "$loc" == */settings/monitoring/reset ]] && ! grep -q 'No events yet' <<<"$(ui_text /activity)"; then pass "Reset history without its confirmation only asks for it"; else fail "Reset history without its confirmation only asks for it ($loc)"; fi
	if ! grep -q 'No events yet' <<<"$acts"; then pass "before the reset Activity lists events (this case's operations)"; else fail "before the reset Activity lists events"; fi
	loc=$(ui_post_loc /settings/monitoring/reset /settings/monitoring/reset --data-urlencode confirm=yes | cut -d' ' -f2)
	if [[ "$loc" == *msg=reset* ]] && grep -q 'No events yet' <<<"$(ui_text /activity)"; then pass "Reset history empties it: Activity has no events"; else fail "Reset history empties it ($loc)"; fi

	jar1=$JAR
	ui_use "$UI" "$RUN/ui-second.jar"
	ui_signin && second=$(ui_code /) || second=none
	ui_use "$UI" "$jar1"
	rc=$(ui_post /settings /settings/sessions)
	ui_use "$UI" "$RUN/ui-second.jar"
	second_after=$(ui_code /)
	ui_use "$UI" "$jar1"
	if [ "$second" = 200 ] && [ "$rc" = 303 ] && [ "$second_after" = 303 ] && [ "$(ui_code /)" = 200 ]; then pass "Sign out the other sessions signs out a second browser and keeps this one"; else fail "Sign out the other sessions ($second, $rc, then $second_after)"; fi
	rm -f "$RUN/ui-second.jar"

	upd() { vol_cat "${HOME_PROJECT}_hearthgate" update-check.json 2>/dev/null | tr -d ' \n' || true; }
	was=off
	grep -q 'Turn the update check off' <<<"$(ui_get /settings)" && was=on
	other=on
	[ "$was" = on ] && other=off
	r1=$(ui_post /settings /settings/updates --data-urlencode "check=$other")
	s1=$(upd)
	r2=$(ui_post /settings /settings/updates --data-urlencode "check=$was")
	s2=$(upd)
	want1=true want2=false
	[ "$other" = off ] && want1=false want2=true
	if [ "$r1 $r2" = "303 303" ] && [ "$s1" = "{\"enabled\":$want1}" ] && [ "$s2" = "{\"enabled\":$want2}" ]; then pass "the update check turns $other and back $was, in update-check.json"; else fail "the update check turns $other and back $was ($r1 $r2; $s1 $s2)"; fi
	rc=$(ui_post /settings /settings/updates)
	if [ "$rc" = 422 ] && [ "$(upd)" = "$s2" ]; then pass "an update-check post without on or off changes nothing"; else fail "an update-check post without on or off changes nothing ($rc)"; fi

	bundle="$RUN/support.tar.gz"
	unpacked="$RUN/support"
	rm -rf "$unpacked" && mkdir -p "$unpacked"
	rc=$(ui_download /settings/support/bundle "$bundle")
	if [ "$rc" = 200 ] && tar -xzf "$bundle" -C "$unpacked" 2>/dev/null && [ -n "$(find "$unpacked" -name hearthgate.yml)" ]; then pass "the support bundle downloads and unpacks, with the settings in it"; else fail "the support bundle downloads and unpacks ($rc)"; fi
	# The install's secrets: both WireGuard keys and the preshared key, the
	# SSH key and the UI's TLS key (a line of each PEM body), the password
	# file, and this session's cookie.
	secrets=$( {
		vol_cat "$HOME_VOL_WG" wg0.conf 2>/dev/null | sed -n 's/^\(PrivateKey\|PresharedKey\) *= *//p'
		sed -n 's/^\(PrivateKey\|PresharedKey\) *= *//p' "$EDGE_DIR/wireguard/wg0.conf" 2>/dev/null
		for f in id_ed25519 tls.key; do vol_cat "${HOME_PROJECT}_hearthgate" "$f" 2>/dev/null | grep -v '^-----' | sed -n 2p; done
		vol_cat "${HOME_PROJECT}_hearthgate" password 2>/dev/null
		awk '!/^#/ && NF >= 7 {print $7} /^#HttpOnly_/ {print $7}' "$JAR"
	} | tr -d '\r' | awk 'length($0) >= 16' | sort -u)
	n=$(grep -c . <<<"$secrets" || true)
	leaked=""
	while IFS= read -r s; do
		[ -n "$s" ] && grep -rqF -- "$s" "$unpacked" && leaked="$leaked ${s:0:6}…"
	done <<<"$secrets"
	if [ "$n" -ge 6 ] && [ -z "$leaked" ] && ! grep -rq 'PRIVATE KEY' "$unpacked"; then pass "the bundle holds none of the install's $n secrets and no PEM private key"; else fail "the bundle holds no secret (searched for $n; found:${leaked:- none}; PEM: $(grep -rl 'PRIVATE KEY' "$unpacked" | head -1 || true))"; fi
	rm -rf "$unpacked" "$bundle"
fi
