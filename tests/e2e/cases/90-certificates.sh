# The UI port and the certificates, on the running stacks:
# - plain HTTP to the UI port answers 308 to https:// on the same host, path
#   and query (400 for a Host that is no hostname), and HTTPS still answers;
# - "Try again now" (POST /hostname/cert/retry) asks Caddy to try again by
#   marking caddy.json, at most once a minute, and only for a published name;
# - Caddy runs with its ACME log (acme.log), which visitors' requests don't fill;
# - "Who can get its certificate" is off for self-signed certificates and, with
#   Let's Encrypt saved but not applied (so nothing calls it), takes a pasted
#   account address and shows the CAA record; the change is then undone;
# - with E2E_LIVE_ACME=1 only (it reaches the internet), switching the
#   certificate authority is a pending change that Apply
#   carries out: Caddy drops the certificate it serves, asks the new authority
#   (Let's Encrypt's practice CA, which refuses e2e.test names, so no
#   certificate comes and Apply's check waits its 3 minutes for one), and,
#   switched back to self-signed, serves Caddy's own certificate again.
#
# Needs case 70 (SSH_OK=1) for the certificate checks; the UI port's checks
# need only home. Leaves the certificates self-signed, as case 70 set them.

echo "== The UI port's redirect, Try again now, and a switch of certificate authority"

# Plain HTTP on the UI port.
red=$(curl -s --max-time 10 -o /dev/null -w '%{http_code} %{redirect_url}' "http://localhost:$UI_PORT/settings?tab=a&b=%20c" || true)
if [ "$red" = "308 https://localhost:$UI_PORT/settings?tab=a&b=%20c" ]; then pass "plain HTTP on the UI port answers 308 to https:// on the same host, path and query"; else fail "plain HTTP on the UI port answers 308 to https:// (got '$red')"; fi
bad=$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H 'Host: bad_host!' "http://localhost:$UI_PORT/" || true)
if [ "$bad" = 400 ]; then pass "plain HTTP with a Host that is no hostname gets 400, not a redirect"; else fail "plain HTTP with a bad Host gets 400 (got '$bad')"; fi
if [ "$(curl -sk --max-time 10 -o /dev/null -w "%{http_code}" "$UI/login" || true)" = 200 ]; then pass "HTTPS on the UI port still answers"; else fail "HTTPS on the UI port still answers"; fi

if [ "${SSH_OK:-0}" != 1 ]; then
	skip "Try again now and a switch of certificate authority (needs case 70's SSH-installed edge)"
else
	host_page="/hostname?name=app.e2e.test"
	# Try again now.
	kick_mark() { vol_cat "$HOME_VOL_CADDY" caddy.json 2>/dev/null | grep -oE '"@id": *"hg-kick-[0-9]+"' || true; }
	mark0=$(kick_mark)
	loc=$(ui_post_loc "$host_page" /hostname/cert/retry --data-urlencode hostname=app.e2e.test)
	if [ "$loc" = "303 /hostname?name=app.e2e.test&msg=retry" ]; then pass "Try again now asks Caddy and goes back to the hostname's page"; else fail "Try again now asks Caddy and goes back to the hostname's page ($loc)"; fi
	mark1=$(kick_mark)
	if [ -n "$mark1" ] && [ "$mark1" != "$mark0" ]; then pass "caddy.json carries a new kick mark ($mark1)"; else fail "caddy.json carries a new kick mark ('$mark0' -> '$mark1')"; fi
	rc=$(ui_post "$host_page" /hostname/cert/retry --data-urlencode hostname=app.e2e.test)
	if [ "$rc" = 409 ] && [ "$(kick_mark)" = "$mark1" ]; then pass "a second try within the minute is refused (409) and writes nothing"; else fail "a second try within the minute is refused ($rc)"; fi
	rc=$(ui_post "$host_page" /hostname/cert/retry --data-urlencode hostname=nope.e2e.test)
	if [ "$rc" = 404 ]; then pass "Try again now for a name that isn't published is 404"; else fail "Try again now for a name that isn't published is 404 ($rc)"; fi
	if ce2_fetch_ok app.e2e.test 30; then pass "app.e2e.test answers after Caddy reloaded"; else fail "app.e2e.test answers after Caddy reloaded"; fi

	# Caddy's ACME log. A missing file is an empty string.
	acme_log() { vol_cat "${HOME_PROJECT}_caddy-logs" acme.log 2>/dev/null || true; }
	if grep -q '"/logs/acme.log"' <<<"$(vol_cat "$HOME_VOL_CADDY" caddy.json)" && grep -q '"logger":"http"' <<<"$(acme_log)"; then pass "Caddy writes its ACME log"; else fail "Caddy writes its ACME log"; fi
	before=$(acme_log | wc -c)
	for _ in 1 2 3 4 5; do
		curl -sk --max-time 5 -o /dev/null --resolve app.e2e.test:443:127.0.0.1 https://app.e2e.test/e2e-acme || true
		curl -s --max-time 5 -o /dev/null http://127.0.0.1:443/ || true
	done
	if [ "$(acme_log | wc -c)" = "$before" ]; then pass "requests and broken handshakes add nothing to the ACME log"; else fail "requests and broken handshakes add nothing to the ACME log"; acme_log | tail -2 | cut -c1-300; fi

	# Who can get its certificate. Let's Encrypt is saved only, never applied.
	acct=https://acme-v02.api.letsencrypt.org/acme/acct/1234567890
	if grep -q 'Who can get its certificate' <<<"$(ui_text "$host_page")"; then fail "self-signed certificates show nothing about CAA"; else pass "self-signed certificates show nothing about CAA"; fi
	kick2=$(vol_cat "$HOME_VOL_CADDY" caddy.json | sha256)
	rc=$(ui_post /settings/certificates /settings/certificates --data-urlencode ca=letsencrypt --data-urlencode email=)
	text=$(ui_text "$host_page")
	if [ "$rc" = 303 ] && grep -q 'Who can get its certificate' <<<"$text" && grep -q 'address isn’t known yet' <<<"$text"; then pass "with Let's Encrypt saved the page asks for the account's address"; else fail "with Let's Encrypt saved the page asks for the account's address ($rc)"; fi
	rc=$(ui_post "$host_page" /hostname/caa/account --data-urlencode hostname=app.e2e.test --data-urlencode "account=$acct/x")
	if [ "$rc" = 400 ]; then pass "an address that isn't an account's is refused (400)"; else fail "an address that isn't an account's is refused ($rc)"; fi
	loc=$(ui_post_loc "$host_page" /hostname/caa/account --data-urlencode hostname=app.e2e.test --data-urlencode "account=$acct")
	if [ "$loc" = "303 /hostname?name=app.e2e.test&msg=account" ]; then pass "a pasted account address is saved"; else fail "a pasted account address is saved ($loc)"; fi
	text=$(ui_text "$host_page")
	# The runner's DNS may not answer for e2e.test: then the page says so.
	if grep -q "accounturi=$acct" <<<"$text"; then pass "the page shows the CAA record to add"
	elif grep -qE 'couldn’t be looked up|is taking a while' <<<"$text"; then pass "the page says that the CAA records couldn't be looked up"
	else fail "the page shows the CAA record to add"; fi
	rc=$(ui_post /settings/certificates /settings/certificates --data-urlencode ca=internal --data-urlencode email=)
	if [ "$rc" = 303 ] && [ "$(vol_cat "$HOME_VOL_CADDY" caddy.json | sha256)" = "$kick2" ]; then pass "back to self-signed, and caddy.json was never touched"; else fail "back to self-signed, and caddy.json was never touched ($rc)"; fi

	# A switch of certificate authority.
	# Any switch to an ACME authority makes Caddy call it at once: no offline variant, so all of it is opt-in.
	if [ "${E2E_LIVE_ACME:-0}" != 1 ]; then
		skip "a switch of certificate authority (opt-in: E2E_LIVE_ACME=1 lets Caddy reach Let's Encrypt's staging CA, about 4 minutes)"
	elif ! command -v openssl >/dev/null 2>&1; then
		skip "a switch of certificate authority (needs openssl on this host to read the served certificate)"
	else
		# served <host>: the issuer and fingerprint of the certificate the edge's 443 serves for host ("" if none).
		served() { openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout -issuer -fingerprint -sha256 2>/dev/null | tr '\n' ' ' || true; }
		# ca_apply <ca> <seconds>: save the authority, Apply it, wait for Apply to end. Prints "<save> <apply>".
		ca_apply() {
			local r1 r2
			r1=$(ui_post /settings/certificates /settings/certificates --data-urlencode "ca=$1" --data-urlencode email=)
			ui_wait 10 /changes 'Switch the certificates to' || true
			r2=$(ui_post /changes /apply --data-urlencode "hash=$(ui_field /changes hash)")
			echo "$r1 $r2"
		}
		cert0=$(served app.e2e.test)
		if grep -q 'Caddy Local Authority' <<<"$cert0"; then pass "before the switch the edge serves Caddy's own certificate"; else fail "before the switch the edge serves Caddy's own certificate ('$cert0')"; fi
		log0=$({ vol_cat "${HOME_PROJECT}_caddy-logs" tls.log 2>/dev/null || true; } | wc -l)
		rcs=$(ca_apply letsencrypt-staging)
		if [ "$rcs" = "303 303" ]; then pass "the switch to Let's Encrypt (practice) is saved as a pending change and Apply starts"; else fail "the switch to Let's Encrypt (practice) is saved and applied ($rcs)"; fi
		dropped=0
		for _ in $(seq 1 30); do
			now=$(served app.e2e.test)
			[ "$now" != "$cert0" ] && { dropped=1; break; }
			sleep 2
		done
		if [ "$dropped" = 1 ]; then pass "Caddy stops serving the old certificate"; else fail "Caddy stops serving the old certificate"; fi
		asked=0
		for _ in $(seq 1 45); do
			new_log=$(vol_cat "${HOME_PROJECT}_caddy-logs" tls.log 2>/dev/null | tail -n "+$((log0 + 1))" || true)
			grep -q 'acme-staging-v02' <<<"$new_log" && { asked=1; break; }
			sleep 2
		done
		if [ "$asked" = 1 ]; then pass "Caddy asks the new authority (Let's Encrypt's practice CA) for app.e2e.test"; else fail "Caddy asks the new authority for app.e2e.test"; tail -2 <<<"$new_log" | cut -c1-300; fi
		if grep -q 'Asking Caddy to drop the old certificate' <<<"$(ui_text /ops)"; then pass "Apply ran its step that drops the old certificate"; else fail "Apply ran its step that drops the old certificate"; fi
		# No certificate comes for e2e.test: Apply's check waits its 3 minutes, unscaled.
		if ui_wait 300 /changes 'Nothing to apply'; then pass "Apply ends with nothing pending"; else fail "Apply ends with nothing pending"; fi

		rcs=$(ca_apply internal)
		if [ "$rcs" = "303 303" ]; then pass "the switch back to self-signed is saved and Apply starts"; else fail "the switch back to self-signed is saved and applied ($rcs)"; fi
		back=""
		for _ in $(seq 1 45); do
			back=$(served app.e2e.test)
			grep -q 'Caddy Local Authority' <<<"$back" && break
			sleep 2
		done
		if grep -q 'Caddy Local Authority' <<<"$back"; then pass "the edge serves Caddy's own certificate again"; else fail "the edge serves Caddy's own certificate again ('$back')"; fi
		if ui_wait 120 /changes 'Nothing to apply'; then pass "that Apply ends with nothing pending"; else fail "that Apply ends with nothing pending"; fi
		if ce2_fetch_ok app.e2e.test 30; then pass "app.e2e.test answers over the self-signed certificate"; else fail "app.e2e.test answers over the self-signed certificate"; fi
	fi
fi
