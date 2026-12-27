# Fresh install: on an empty directory, `up -d`, the wizard over
# HTTP with the manual edge path give a working web path, home's WireGuard
# picking up its wg0.conf by itself; the app sees the client's address; :80 redirects to 443;
# a new published app reaches Caddy with no restart.
#
# Leaves for later cases: the stacks running, the UI claimed and signed in
# (ui_use as run.sh set it), app.e2e.test and new.e2e.test published to
# e2e-app (whoami on hearthgate-dmz), the edge marked up to date, and
# STEP1_OK=1 when the tunnel came up.

echo "== Step 1: fresh install, the wizard over HTTP, the manual edge path"
STEP1_OK=0
# The stack's own error, when it can't start (an engine too old, say), ahead of
# the failures that follow from it.
up_out=$(home up -d 2>&1) || { echo "home up -d failed:"; tail -5 <<<"$up_out"; }
hg_id=$(home ps -q hearthgate)
if ui_claim "$hg_id"; then pass "the setup code from the log claims the UI and the password signs in"; else fail "the setup code from the log claims the UI and the password signs in"; fi
if ui_wait 30 /setup/vps 'name="addr"'; then pass "with no settings the wizard opens at Your VPS"; else fail "with no settings the wizard opens at Your VPS"; fi
# Until setup is done the other pages send the browser to the wizard.
gate=$(for p in / /edge /hostnames /settings; do _uc -o /dev/null -w '%{http_code} %header{location};' "$UI$p" || true; done)
if [ "$gate" = "303 /setup;303 /setup;303 /setup;303 /setup;" ] && [ "$(ui_code /settings/backup)" = 200 ]; then pass "before setup the pages redirect to the wizard, the backup page answers"; else fail "before setup the pages redirect to the wizard ($gate)"; fi

# One page per step; /setup goes to the step to go on with, an old ?step= link to its page.
steps=$(for p in /setup "/setup?step=hostname"; do _uc -o /dev/null -w '%{http_code} %header{location};' "$UI$p" || true; done)
if [ "$steps" = "303 /setup/vps;303 /setup/hostname;" ]; then pass "/setup and an old ?step= link go to the step's own page"; else fail "/setup and an old ?step= link go to the step's own page ($steps)"; fi
wiz() { local step=$1; shift; ui_post "/setup/$step" /setup/save --data-urlencode "step=$step" --data-urlencode go=next "$@"; }
loc1=$(ui_post_loc /setup/vps /setup/save --data-urlencode step=vps --data-urlencode go=next --data-urlencode "addr=$HOST_IP" --data-urlencode wg-port=51820)
rc1=${loc1%% *}
if [ "$loc1" = "303 /setup/hostname" ]; then pass "saving the VPS step goes to the hostname step's page"; else fail "saving the VPS step goes to the hostname step's page ($loc1)"; fi
rc2=$(wiz hostname --data-urlencode host=app.e2e.test --data-urlencode target=e2e-app:80)
rc3=$(ui_post /setup/certificates /setup/generate --data-urlencode step=certificates --data-urlencode ca=internal --data-urlencode email=)
if [ "$rc1 $rc2 $rc3" = "303 303 303" ]; then pass "the wizard takes the VPS, hostname and certificate steps, then Generate"; else fail "the wizard takes the VPS, hostname and certificate steps, then Generate ($rc1 $rc2 $rc3)"; fi

if ui_wait 60 "/setup/install/download" 'href="/edge/bundle"'; then pass "Generate finishes and the install step offers the edge download"; else fail "Generate finishes and the install step offers the edge download"; ui_text "/setup/install/download" | cut -c1-400; fi
loc=$(_uc -o /dev/null -w '%{http_code} %header{location}' "$UI/setup/install?how=manual" || true)
if [ "$loc" = "303 /setup/install/download" ]; then pass "an old /setup/install?how=manual link goes to the Download sub-step"; else fail "an old /setup/install?how=manual link goes to the Download sub-step ($loc)"; fi
refuse "the UI asks for no restart of home's WireGuard" grep -qF "restart wireguard" <<<"$(ui_text /ops)$(ui_text /setup/install/download)"
says "the same page has the commands to run on the VPS" "docker compose up -d --remove-orphans" "$(ui_get /setup/install/download)"
if [ -n "$(vol_cat "$HOME_VOL_WG" wg0.conf 2>/dev/null)" ] && vol_cat "$HOME_VOL_CADDY" caddy.json 2>/dev/null | grep -q app.e2e.test; then
	pass "home's wg0.conf and caddy.json are in their volumes"
else
	fail "home's wg0.conf and caddy.json are in their volumes"
fi
# Until Go live sees the edge answer and the tunnel up, Caddy asks for no certificate.
if vol_cat "$HOME_VOL_CADDY" caddy.json 2>/dev/null | grep -q '"disable_certificates": true'; then pass "Generate's caddy.json holds certificates back"; else fail "Generate's caddy.json holds certificates back"; fi

# The manual path: the user downloads the edge files and unpacks them on the VPS.
rc=$(ui_download /edge/bundle "$RUN/edge.tar.gz")
if [ "$rc" = 200 ] && edge_unpack "$RUN/edge.tar.gz" && [ -f "$EDGE_DIR/compose.yml" ] && [ -f "$EDGE_DIR/wireguard/wg0.conf" ] && [ -f "$EDGE_DIR/nginx/nginx.conf" ]; then
	pass "the edge .tar.gz downloads and unpacks into the edge directory"
else
	fail "the edge .tar.gz downloads and unpacks into the edge directory ($rc; $(tar -tzf "$RUN/edge.tar.gz" 2>&1 | tr '\n' ' ' | cut -c1-200))"
fi
if edge up -d >/dev/null 2>&1; then pass "the edge starts from the unpacked files (docker compose up -d)"; else fail "the edge starts from the unpacked files"; edge up -d 2>&1 | tail -5 || true; fi
docker run -d --name e2e-app --network hearthgate-dmz "$WHOAMI" >/dev/null
# Home's WireGuard picks up wg0.conf by itself: a container restart (about 8 s), then the handshake.
if wait_handshake 90; then
	STEP1_OK=1
	pass "the tunnel comes up by itself (WireGuard handshake)"
else
	fail "the tunnel comes up by itself (WireGuard handshake)"
	echo "--- home wireguard"; home logs --tail 15 wireguard 2>&1 || true
	echo "--- edge wireguard"; edge logs --tail 15 wireguard 2>&1 || true
fi

echo "== The web path: internet -> edge nginx -> tunnel -> Caddy -> app"
# fetch <host> [path]: over the edge's 443 on this host.
fetch() { curl -sk --max-time 10 --resolve "$1:443:127.0.0.1" "https://$1${2:-/}"; }
# fetch_ok <host> [seconds]: until whoami answers for host.
fetch_ok() { local _; for _ in $(seq 1 "$(( ${2:-60} / 2 ))"); do fetch "$1" | grep -q '^Hostname:' && return 0; sleep 2; done; return 1; }
if fetch_ok app.e2e.test 90; then
	pass "the published app answers over HTTPS through the edge"
else
	fail "the published app answers over HTTPS through the edge"
	echo "--- caddy"; home logs --tail 15 caddy 2>&1 || true
	echo "--- edge nginx"; edge logs --tail 15 nginx 2>&1 || true
fi
# Go live released the hold, and Caddy's TLS log, which Hearthgate reads, says the certificate came.
if ! vol_cat "$HOME_VOL_CADDY" caddy.json 2>/dev/null | grep -q disable_certificates; then pass "Go live released the certificate hold"; else fail "Go live released the certificate hold"; fi
tls_log=$(vol_cat "${HOME_PROJECT}_caddy-logs" tls.log 2>/dev/null || true)
if grep -q '"msg":"certificate obtained successfully","identifier":"app.e2e.test"' <<<"$tls_log"; then pass "Caddy's TLS log in caddy-logs says app.e2e.test's certificate was obtained"; else fail "Caddy's TLS log in caddy-logs says app.e2e.test's certificate was obtained"; tail -3 <<<"$tls_log" | cut -c1-300; fi
# A client on the edge's own network reaches nginx with its own address, so
# the address the app sees must be exactly that one.
client=$(docker run --rm --network hearthgate-edge --add-host app.e2e.test:10.211.0.3 "$ALPINE" \
	sh -c 'echo "client $(hostname -i)"; wget -qO- -T 10 --no-check-certificate https://app.e2e.test/' 2>/dev/null | tr -d '\r' || true)
client_ip=$(awk '$1=="client" {print $2}' <<<"$client")
xff=$(awk 'tolower($1)=="x-forwarded-for:" {print $2}' <<<"$client")
if [ -n "$client_ip" ] && [ "$xff" = "$client_ip" ]; then
	pass "the app on dmz sees the client's address in X-Forwarded-For ($xff)"
else
	fail "the app on dmz sees the client's address in X-Forwarded-For (client '$client_ip', got '$xff')"
fi
redirect=$(curl -sI --max-time 10 -H 'Host: app.e2e.test' "http://127.0.0.1/x?y=1" | tr -d '\r' | awk 'NR==1 {code=$2} tolower($1)=="location:" {loc=$2} END {print code, loc}' || true)
case $redirect in
	30[178]" https://app.e2e.test/x?y=1") pass "plain HTTP on :80 redirects to HTTPS on 443 ($redirect)" ;;
	*) fail "plain HTTP on :80 redirects to HTTPS on 443 (got '$redirect')" ;;
esac

# Leave the wizard and mark the edge updated, as the user would.
# The install step may close by itself once the edge answers, before this
# looks or between its page read and its post (then the post has no token):
# either way, it counts as closed once the install page is gone.
rc=closed
[ "$(ui_code /setup/install/golive)" = 200 ] && rc=$(ui_post /setup/install/golive /setup/finish)
[ "$rc" != 303 ] && [ "$(ui_code /setup/install/golive)" != 200 ] && rc=closed
if [[ "$rc" =~ ^(303|closed)$ ]] && [ "$(ui_code /)" = 200 ]; then pass "the wizard closes onto the dashboard ($rc)"; else fail "the wizard closes onto the dashboard ($rc)"; fi
host_page=$(ui_text "/hostname?name=app.e2e.test")
if grep -q "app.e2e.test" <<<"$host_page" && ! grep -qE "Try again now|refusing new tries|couldn&#39;t reach|couldn't reach" <<<"$host_page"; then pass "with the certificate obtained, the hostname page names no certificate problem"; else fail "with the certificate obtained, the hostname page names no certificate problem"; grep -oE ".{0,80}(Try again now|refusing|reach).{0,120}" <<<"$host_page" | head -3 || true; fi
if ui_wait 60 / 'renews by itself'; then pass "the Dashboard says that the self-signed certificate renews by itself"; else fail "the Dashboard says that the self-signed certificate renews by itself"; fi
dash=$(ui_text /)
if grep -q "No outages" <<<"$dash" && ! grep -qE "[0-9]+ outages?" <<<"$dash"; then pass "setting up counts as no outage"; else fail "setting up counts as no outage"; grep -oE ".{0,60}outage.{0,40}" <<<"$dash" | head -3 || true; fi
edge_hash=$(ui_field /edge hash)
rc=$(ui_post /edge /edge/copied --data-urlencode "hash=$edge_hash")
if [ -n "$edge_hash" ] && [ "$rc" = 303 ]; then pass "the Edge page marks the hand-copied files done"; else fail "the Edge page marks the hand-copied files done ($rc, hash '$edge_hash')"; fi

echo "== Publishing a second app reaches Caddy with no restart"
caddy_id=$(home ps -q caddy)
caddy_before=$(docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$caddy_id")
rc=$(ui_post /hostnames/new /hostnames/add --data-urlencode hostname=new.e2e.test --data-urlencode target=e2e-app:80)
if [ "$rc" = 303 ]; then pass "the Hostnames page saves new.e2e.test"; else fail "the Hostnames page saves new.e2e.test ($rc)"; fi
review=$(ui_get /changes)
says "Changes lists caddy.json" "caddy.json" "$review"
if grep -q "No change on the edge." <<<"$review" && ! grep -q "restarts WireGuard" <<<"$review" && ! grep -q '<span class="mono small">[^<]*wg0.conf' <<<"$review"; then pass "publishing an app changes no tunnel or edge file"; else fail "publishing an app changes no tunnel or edge file"; grep -o '<span class="mono small">[^<]*</span>' <<<"$review" | head -5 || true; fi
rc=$(ui_post /changes /apply --data-urlencode "hash=$(ui_field "$review" hash)")
if [ "$rc" = 303 ]; then pass "Apply starts"; else fail "Apply starts ($rc)"; fi
if fetch_ok new.e2e.test 60; then pass "new.e2e.test answers through the edge"; else fail "new.e2e.test answers through the edge"; fi
caddy_after=$(docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$caddy_id")
if [ "$caddy_before" = "$caddy_after" ]; then pass "Caddy was not restarted (it reloads caddy.json by itself)"; else fail "Caddy was not restarted ($caddy_before -> $caddy_after)"; fi
if ui_wait 20 /changes 'Nothing to apply'; then pass "after Apply nothing is pending"; else fail "after Apply nothing is pending"; fi
