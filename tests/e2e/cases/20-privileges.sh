# Privileges, read from `docker inspect` of every
# container in both stacks: NET_ADMIN only on the WireGuard containers;
# Hearthgate as 65532 with no capabilities and no shell; every service
# read-only with no-new-privileges; every consumer's Hearthgate-written
# volume (home) or directory (edge) mounted read-only.

echo "== Privileges, from docker inspect"
# containers <project>: "<id> <service>" per running container.
containers() { docker ps -q --filter "label=com.docker.compose.project=$1" | while read -r id; do echo "$id $(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$id")"; done; }
all=$( { containers "$HOME_PROJECT" | sed 's/$/ home/'; containers "$EDGE_PROJECT" | sed 's/$/ edge/'; } )
for want in "wireguard home" "caddy home" "hearthgate home" "wireguard edge" "nginx edge"; do
	grep -q " $want\$" <<<"$all" || fail "the $want container is running, so its privileges can be read"
done

bad_admin="" bad_ro="" bad_nnp="" bad_vol="" consumers=""
while read -r id svc side; do
	[ -n "$id" ] || continue
	name="$side/$svc"
	caps=$(docker inspect -f '{{join .HostConfig.CapAdd ","}}' "$id")
	if [[ ",$caps," == *,NET_ADMIN,* || ",$caps," == *,CAP_NET_ADMIN,* ]]; then
		[ "$svc" = wireguard ] || bad_admin="$bad_admin $name"
	elif [ "$svc" = wireguard ]; then
		bad_admin="$bad_admin $name(missing)"
	fi
	[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$id")" = true ] || bad_ro="$bad_ro $name"
	docker inspect -f '{{join .HostConfig.SecurityOpt " "}}' "$id" | grep -qE '(^| )no-new-privileges(:true)?( |$)' || bad_nnp="$bad_nnp $name"
	[ "$name" = home/hearthgate ] && continue
	# Mounts of what Hearthgate writes: home's wireguard and caddy volumes,
	# and the edge directory's files. Docker Desktop on Windows reports bind
	# sources as C:\... (Compose) or C:/..., not Git Bash's /c/...: compare
	# with forward slashes against hostpath's form too.
	edge_src=$(hostpath "$EDGE_DIR")
	while read -r type src dst rw; do
		src=${src//\\//}
		case "$type:$src" in
			volume:"$HOME_VOL_WG" | volume:"$HOME_VOL_CADDY" | bind:"$EDGE_DIR"/* | bind:"$edge_src"/*)
				consumers="$consumers $name"
				[ "$rw" = false ] || bad_vol="$bad_vol $name:$dst"
				;;
		esac
	done < <(docker inspect -f '{{range .Mounts}}{{.Type}} {{if eq .Type "volume"}}{{.Name}}{{else}}{{.Source}}{{end}} {{.Destination}} {{.RW}}{{"\n"}}{{end}}' "$id")
done <<<"$all"
if [ -z "$bad_admin" ]; then pass "NET_ADMIN only on the two WireGuard containers"; else fail "NET_ADMIN only on the two WireGuard containers:$bad_admin"; fi
if [ -z "$bad_ro" ]; then pass "every service's root filesystem is read-only"; else fail "every service's root filesystem is read-only:$bad_ro"; fi
if [ -z "$bad_nnp" ]; then pass "every service runs with no-new-privileges"; else fail "every service runs with no-new-privileges:$bad_nnp"; fi
missing=""
for c in home/wireguard home/caddy edge/wireguard edge/nginx; do [[ " $consumers " == *" $c "* ]] || missing="$missing $c"; done
if [ -z "$bad_vol$missing" ]; then pass "every consumer mounts what Hearthgate writes read-only"; else fail "every consumer mounts what Hearthgate writes read-only:$bad_vol${missing:+ (no such mount:$missing)}"; fi

hg_id=$(home ps -q hearthgate)
hg=$(docker inspect -f '{{.Config.User}}|{{join .HostConfig.CapAdd ","}}|{{join .HostConfig.CapDrop ","}}' "$hg_id")
if [ "$hg" = "65532:0||ALL" ]; then pass "Hearthgate runs as 65532 with every capability dropped and none added"; else fail "Hearthgate runs as 65532 with every capability dropped and none added (user|add|drop: $hg)"; fi
# The process itself: no effective or permitted capabilities, as seen by the host.
# Where the engine runs in a VM (Docker Desktop, macOS: no /proc) the read
# fails; `|| true` keeps pipefail from ending the run, and the check skips.
pid=$(docker inspect -f '{{.State.Pid}}' "$hg_id")
eff=$(awk '/^Cap(Eff|Prm):/ {print $2}' "/proc/$pid/status" 2>/dev/null | sort -u | tr '\n' ' ' || true)
if [ "$eff" = "0000000000000000 " ]; then pass "Hearthgate's process has no effective or permitted capabilities"; elif [ -z "$eff" ]; then skip "Hearthgate's capabilities from /proc (the engine's processes are not visible here)"; else fail "Hearthgate's process has no effective or permitted capabilities ($eff)"; fi
refuse "docker compose exec hearthgate sh fails (no shell in the image)" home exec -T hearthgate sh -c true
refuse "the image has no ctl either" home exec -T hearthgate ctl
