# SSH edge install: the wizard installs the edge over SSH. A fresh
# home is set up through the wizard with its SSH path: Hearthgate makes its
# key, the user authorises it on the VPS, the first test shows the VPS's host
# key, the user compares it with ssh-keygen -lf there and trusts it, the next
# test signs in strictly, and "Install the edge" sends the edge its files and
# starts it. After `docker compose restart wireguard` the web path works.
#
# The stand-in VPS is a container (e2e-vps): sshd, the docker CLI with the
# compose plugin on the engine's socket, and a `hearthgate` user in the
# socket's group whose home is the same path on this host as in the
# container, so the edge's bind mounts resolve. It sits on hearthgate-mgmt
# at $VPS_IP_A with the alias $VPS_NAME, the VPS address home is given; it
# forwards WireGuard's UDP port to the edge's published port on this host
# (DNAT in its own network namespace, so nothing there listens on it). Home
# WireGuard and Hearthgate both reach it on mgmt, so the address can move
# (case 76) by reconnecting it with another IP under the same alias.
#
# Starts from scratch: the earlier cases' edge and home are taken down. Leaves
# the stacks running, the UI claimed and signed in, app.e2e.test published,
# SSH on, EDGE_DIR/EDGE_PROJECT naming the SSH-installed edge (so `edge` and
# wait_handshake use it) and SSH_OK=1 when the tunnel came up.

echo "== Step 2: the wizard installs the edge over SSH"
SSH_OK=0
VPS=e2e-vps
VPS_IMAGE=hearthgate-e2e-vps
VPS_NAME=vps.e2e.test
VPS_IP_A=10.210.2.60
VPS_IP_B=10.210.2.61
VPS_HOME="$RUN/sshvps/home"   # the VPS user's home, the same path here and in the container
VPS_EDGE="$VPS_HOME/hearthgate"

# vps_sh <command>: a shell on the VPS as the hearthgate user, in its home.
vps_sh() { docker exec -u hearthgate -w "$VPS_HOME" "$VPS" sh -c "$1"; }
# ce2_fetch_ok <host> [seconds]: until whoami answers for host over the edge's 443 on this host.
ce2_fetch_ok() {
	local _
	for _ in $(seq 1 "$(( ${2:-60} / 2 ))"); do
		curl -sk --max-time 5 --resolve "$1:443:127.0.0.1" "https://$1/" | grep -q '^Hostname:' && return 0
		sleep 2
	done
	return 1
}
# page <path>: the page's text with the HTML entities the templates use turned back.
page() { ui_text "$1" | sed -e 's/&#43;/+/g' -e "s/&#39;/'/g" -e 's/&#34;/"/g' -e 's/&lt;/</g' -e 's/&gt;/>/g' -e 's/&amp;/\&/g'; }
# op_post <page> <action> [curl args]: ui_post for a button that starts an
# operation, again every 2 s for up to 90 s while another one runs (409).
op_post() {
	local rc _
	for _ in $(seq 1 45); do
		rc=$(ui_post "$@")
		[ "$rc" = 409 ] || break
		sleep 2
	done
	echo "$rc"
}
# started <container-id...>: each container's start time and restart count.
started() { docker inspect -f '{{.Name}} {{.State.StartedAt}} {{.RestartCount}}' "$@" 2>/dev/null | sort; }
# edge_hs: the edge's latest handshake time with home (0 if none).
edge_hs() { edge exec -T wireguard wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}' | head -1 || true; }

# The VPS's start-up: the user, Docker's group, sshd's host keys, and the
# WireGuard forward. Runs again on every start (a daemon restart, case 78).
VPS_INIT='
set -e
gname=$(getent group "$DOCKER_GID" | cut -d: -f1)
[ -n "$gname" ] || { addgroup -g "$DOCKER_GID" dockerhost; gname=dockerhost; }
if ! id hearthgate >/dev/null 2>&1; then
	adduser -D -u "$VPS_UID" -h "$VPS_HOME" -s /bin/sh hearthgate
	sed -i "s/^hearthgate:!/hearthgate:*/" /etc/shadow
	addgroup hearthgate "$gname"
fi
ssh-keygen -A >/dev/null
iptables -t nat -C PREROUTING -p udp --dport 51820 -j DNAT --to-destination "$EDGE_PUBLIC:51820" 2>/dev/null ||
	iptables -t nat -A PREROUTING -p udp --dport 51820 -j DNAT --to-destination "$EDGE_PUBLIC:51820"
iptables -t nat -C POSTROUTING -p udp -d "$EDGE_PUBLIC" --dport 51820 -j MASQUERADE 2>/dev/null ||
	iptables -t nat -A POSTROUTING -p udp -d "$EDGE_PUBLIC" --dport 51820 -j MASQUERADE
exec /usr/sbin/sshd -D -e -o PasswordAuthentication=no -o StrictModes=no
'

# Away with the earlier cases' edge and home: this case installs both afresh.
docker rm -f e2e-app "$VPS" >/dev/null 2>&1 || true
edge down -v --remove-orphans >/dev/null 2>&1 || true
home down -v --remove-orphans >/dev/null 2>&1 || true
EDGE_DIR="$VPS_EDGE"
EDGE_PROJECT=hearthgate-edge   # the name in the edge's compose.yml, which Hearthgate runs over SSH

if ! docker build -q -t "$VPS_IMAGE" - >/dev/null <<EOF
FROM $ALPINE
RUN apk add --no-cache openssh-server docker-cli docker-cli-compose iptables
EOF
then
	fail "the stand-in VPS image builds (sshd, docker CLI, compose plugin)"
fi

home up -d >/dev/null 2>&1 || true
hg_id=$(home ps -q hearthgate)
if ui_claim "$hg_id"; then pass "a fresh install is claimed and signed in"; else fail "a fresh install is claimed and signed in"; fi
docker run -d --name e2e-app --network hearthgate-dmz "$WHOAMI" >/dev/null

mkdir -p "$VPS_HOME" && chmod 755 "$VPS_HOME"
# The socket's group as the engine's host sees it, read in a container:
# on Docker Desktop the socket is in the VM (host `stat` sees another file, and
# macOS stat has no -c); on Linux it is the same gid as host `stat`.
DOCKER_GID=$(docker run --rm -v /var/run/docker.sock:/s "$ALPINE" stat -c %g /s 2>/dev/null || true)
if docker run -d --name "$VPS" --restart unless-stopped --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
	--network hearthgate-mgmt --ip "$VPS_IP_A" --network-alias "$VPS_NAME" \
	-v /var/run/docker.sock:/var/run/docker.sock -v "$VPS_HOME:$VPS_HOME" \
	-e DOCKER_GID="$DOCKER_GID" -e VPS_UID="$(id -u)" -e VPS_HOME="$VPS_HOME" -e EDGE_PUBLIC="$HOST_IP" \
	"$VPS_IMAGE" sh -c "$VPS_INIT" >/dev/null && sleep 2 && vps_sh 'docker compose version' >/dev/null 2>&1; then
	pass "the stand-in VPS runs sshd, and its hearthgate user runs docker compose"
else
	fail "the stand-in VPS runs sshd, and its hearthgate user runs docker compose"
	docker logs --tail 10 "$VPS" 2>&1 || true
fi

ui_wait 30 /setup 'name="addr"' || true
wiz() { local step=$1; shift; ui_post "/setup?step=$step" /setup/save --data-urlencode "step=$step" --data-urlencode go=next "$@"; }
rc1=$(wiz vps --data-urlencode "addr=$VPS_NAME" --data-urlencode wg-port=51820)
rc2=$(wiz hostname --data-urlencode host=app.e2e.test --data-urlencode target=e2e-app:80)
rc3=$(wiz certificates --data-urlencode ca=internal --data-urlencode email=)
rc4=$(ui_post "/setup?step=review" /setup/generate --data-urlencode step=review)
if [ "$rc1 $rc2 $rc3 $rc4" = "303 303 303 303" ]; then pass "the wizard takes the VPS name $VPS_NAME, a hostname and certificates, then Generate"; else fail "the wizard takes the VPS name, a hostname and certificates, then Generate ($rc1 $rc2 $rc3 $rc4)"; fi
if vol_cat "$HOME_VOL_WG" wg0.conf 2>/dev/null | grep -q "^Endpoint *= *$VPS_IP_A:51820"; then pass "home's wg0.conf has the name's resolved address ($VPS_IP_A) as its Endpoint"; else fail "home's wg0.conf has the name's resolved address as its Endpoint"; vol_cat "$HOME_VOL_WG" wg0.conf 2>/dev/null | grep -i endpoint || true; fi

SETUP_SSH="/setup?step=install&how=ssh"
if ui_wait 60 "$SETUP_SSH" 'action="/setup/ssh/key"|action="/setup/ssh/test"'; then pass "Generate finishes and the install step offers SSH"; else fail "Generate finishes and the install step offers SSH"; ui_text "$SETUP_SSH" | cut -c1-400; fi
rc=$(ui_post "$SETUP_SSH" /setup/ssh/key)
key_line=$(page "$SETUP_SSH" | grep -o 'ssh-ed25519 [A-Za-z0-9+/=]* hearthgate-web' | head -1 || true)
if [ "$rc" = 303 ] && [ -n "$key_line" ]; then pass "Hearthgate makes its SSH key and shows the line for authorized_keys"; else fail "Hearthgate makes its SSH key and shows the line for authorized_keys ($rc)"; fi
# What the page tells the user to run on the VPS.
vps_sh "umask 077; mkdir -p ~/.ssh; echo \"$key_line\" >> ~/.ssh/authorized_keys" || true

# ssh_test: "Test connection" with the fields as the page fills them.
ssh_test() {
	local html
	html=$(ui_get "$SETUP_SSH")
	op_post "$SETUP_SSH" /setup/ssh/test --data-urlencode user=hearthgate \
		--data-urlencode "ssh-host=$(ui_field "$html" ssh-host)" --data-urlencode "dir=$(ui_field "$html" dir)" \
		--data-urlencode "ssh-port=$(ui_field "$html" ssh-port)"
}
rc=$(ssh_test)
if [ "$rc" = 303 ] && ui_wait 60 "$SETUP_SSH" 'action="/setup/ssh/trust"'; then pass "the first test stops at the VPS's host key, unsigned in"; else fail "the first test stops at the VPS's host key ($rc)"; ui_text "$SETUP_SSH" | cut -c1-400; fi
vps_fp=$(docker exec "$VPS" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $2}' || true)
says "the page shows the fingerprint ssh-keygen -lf prints on the VPS ($vps_fp)" "${vps_fp:-no fingerprint}" "$(page "$SETUP_SSH")"
says "the page names the command that prints it" "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" "$(ui_text "$SETUP_SSH")"
html=$(ui_get "$SETUP_SSH")
rc=$(ui_post "$SETUP_SSH" /setup/ssh/trust --data-urlencode "test=$(ui_field "$html" test)")
if [ "$rc" = 303 ] && vol_cat "${HOME_PROJECT}_hearthgate" known_hosts 2>/dev/null | grep -q "$VPS_NAME"; then pass "It matches: trust it pins the host key in known_hosts"; else fail "trusting pins the host key in known_hosts ($rc)"; fi
rc=$(ssh_test)
if [ "$rc" = 303 ] && ui_wait 90 "$SETUP_SSH" 'Connected as'; then pass "the next test signs in with the pinned key and finds Docker and Compose"; else fail "the next test signs in with the pinned key ($rc)"; ui_text "$SETUP_SSH" | cut -c1-500; fi

rc=$(op_post "$SETUP_SSH" /setup/ssh/deploy)
if [ "$rc" = 303 ]; then pass "Install the edge starts"; else fail "Install the edge starts ($rc)"; fi
running=""
for _ in $(seq 1 60); do
	running=$(edge ps --services --status running 2>/dev/null | sort | tr '\n' ' ' || true)
	[ "$running" = "nginx wireguard " ] && break
	sleep 2
done
if [ "$running" = "nginx wireguard " ] && [ -f "$VPS_EDGE/compose.yml" ] && [ -f "$VPS_EDGE/wireguard/wg0.conf" ] && [ -f "$VPS_EDGE/nginx/nginx.conf" ]; then
	pass "the edge's files are in ~/hearthgate on the VPS and both containers run"
else
	fail "the edge's files are on the VPS and both containers run ('$running')"
	ui_text /ops | cut -c1-600
fi
# The modes as the VPS sees them, read with its stat (macOS stat has no -c).
modes=$(docker exec "$VPS" stat -c %a "$VPS_EDGE" "$VPS_EDGE/wireguard/wg0.conf" 2>/dev/null | tr '\n' ' ' || true)
if [ "$modes" = "700 644 " ]; then pass "the edge directory is 0700 and its wg0.conf 0644"; else fail "the edge directory is 0700 and its wg0.conf 0644 (got $modes)"; fi

if home restart wireguard >/dev/null 2>&1 && wait_handshake 60; then
	SSH_OK=1
	pass "after docker compose restart wireguard the tunnel comes up"
else
	fail "after docker compose restart wireguard the tunnel comes up"
	echo "--- home wireguard"; home logs --tail 10 wireguard 2>&1 || true
	echo "--- edge wireguard"; edge logs --tail 10 wireguard 2>&1 || true
fi
if ce2_fetch_ok app.e2e.test 90; then pass "app.e2e.test answers through the SSH-installed edge"; else fail "app.e2e.test answers through the SSH-installed edge"; fi
rc=closed
[ "$(ui_code "$SETUP_SSH")" = 200 ] && rc=$(ui_post "$SETUP_SSH" /setup/finish)
if [[ "$rc" =~ ^(303|closed)$ ]] && [ "$(ui_code /)" = 200 ]; then pass "the wizard closes onto the dashboard ($rc)"; else fail "the wizard closes onto the dashboard ($rc)"; fi
if ui_wait 60 /review 'Nothing to apply'; then pass "after the SSH install nothing is pending"; else fail "after the SSH install nothing is pending"; fi
cfg_yml=$(vol_cat "${HOME_PROJECT}_hearthgate" hearthgate.yml 2>/dev/null || true)
if grep -qE '^[[:space:]]*user:[[:space:]]*hearthgate$' <<<"$cfg_yml" && ! grep -qE '^[[:space:]]*(ssh_port|https_port|http_port):' <<<"$cfg_yml"; then pass "hearthgate.yml uses the unified Settings schema for SSH"; else fail "hearthgate.yml uses the unified Settings schema for SSH"; echo "$cfg_yml" | head -20; fi
