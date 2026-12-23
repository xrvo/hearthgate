# Backup and restore: a backup taken through the
# UI and restored through the wizard on a fresh install brings the tunnel back
# by itself (home's WireGuard picks up the restored wg0.conf), with the edge left as it is: still
# running from the first install, its files unchanged. A wrong passphrase is
# refused and writes nothing.
#
# Needs case 10 (STEP1_OK=1). Leaves the stacks running, home on the restored
# settings, the UI claimed again with $UI_PW and signed in.

echo "== Backup through the UI, restore onto a fresh install"

# edge_sums: every file in the edge directory with its SHA-256.
# Use sha256 (lib.sh) per file, as macOS may lack sha256sum.
edge_sums() { (cd "$EDGE_DIR" && find . -type f | LC_ALL=C sort | while IFS= read -r f; do echo "$(sha256 <"$f")  $f"; done); }
# edge_started: when each edge container started, and its restart count.
edge_started() {
	local ids
	ids=$(edge ps -q 2>/dev/null || true)
	[ -n "$ids" ] || return 0
	# shellcheck disable=SC2086
	docker inspect -f '{{.Name}} {{.State.StartedAt}} {{.RestartCount}}' $ids 2>/dev/null | sort || true
}
# edge_handshake: the edge's latest handshake time with home (0 if none).
edge_handshake() { edge exec -T wireguard wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}' | head -1 || true; }

# backup_post <passphrase> <confirm> <file>: Settings -> Backup, the body
# saved to file; prints the status.
backup_post() {
	local csrf
	csrf=$(ui_field /settings/backup csrf)
	_uc -o "$(hostpath "$3")" -w '%{http_code}' -X POST -H "Origin: $UI" --data-urlencode "csrf=$csrf" \
		--data-urlencode "passphrase=$1" --data-urlencode "confirm=$2" "$UI/settings/backup" || true
}
# restore_post <file> <passphrase> <page-out>: the wizard's restore form as a
# multipart upload with the page's CSRF token and the UI's Origin; the answer
# page saved to page-out; prints the status. 303 leads to the page that asks.
restore_post() {
	local csrf
	csrf=$(ui_field /setup/restore csrf)
	_uc -o "$(hostpath "$3")" -w '%{http_code}' -X POST -H "Origin: $UI" --form-string "csrf=$csrf" \
		-F "backup=@$(hostpath "$1");type=application/octet-stream" --form-string "passphrase=$2" \
		"$UI/setup/restore" || true
}
# restore_confirm <page> <page-out>: confirm what page (HTML) asks; the answer
# page saved to page-out; prints the status.
restore_confirm() {
	_uc -o "$(hostpath "$2")" -w '%{http_code}' -X POST -H "Origin: $UI" --data-urlencode "csrf=$(ui_field "$1" csrf)" \
		--data-urlencode "held=$(ui_field "$1" held)" --data-urlencode "current=$(ui_field "$1" current)" \
		"$UI/setup/restore/confirm" || true
}
# A page never written (the UI didn't answer) reads as empty, so its check fails and the run goes on.
page_text() { [ -f "$1" ] || return 0; tr '\r\n' '  ' <"$1" | sed 's/<[^>]*>/ /g' | tr -s ' '; }

if [ "${STEP1_OK:-0}" != 1 ]; then
	skip "backup and restore (needs case 10's working tunnel)"
else
	BK_PASS=e2e-backup-passphrase-42
	BK="$RUN/hearthgate.hgbackup"

	rc=$(backup_post short short "$RUN/short.html")
	if [ "$rc" = 422 ] && [ ! -s "$BK" ]; then pass "Settings -> Backup refuses a short passphrase ($rc)"; else fail "Settings -> Backup refuses a short passphrase ($rc)"; fi
	rc=$(backup_post "$BK_PASS" "$BK_PASS" "$BK")
	if [ "$rc" = 200 ] && [ "$(head -c 8 "$BK" 2>/dev/null)" = HGBACKUP ]; then
		pass "Settings -> Backup downloads an HGBACKUP file ($(( $(wc -c <"$BK") )) bytes)"
	else
		fail "Settings -> Backup downloads an HGBACKUP file ($rc)"
	fi

	# What the restore must bring back, and what it must leave alone.
	wg_before=$(vol_sum "$HOME_VOL_WG" wg0.conf)
	edge_files_before=$(edge_sums)
	edge_started_before=$(edge_started)

	# A fresh install: home's containers and volumes go; the edge stays up.
	docker rm -f e2e-app >/dev/null 2>&1 || true
	home down -v >/dev/null 2>&1 || true
	if [ -z "$(docker volume ls -q --filter "name=^${HOME_VOL_WG}$")" ]; then pass "home is removed with its volumes"; else fail "home is removed with its volumes"; fi
	home up -d >/dev/null 2>&1 || true
	docker run -d --name e2e-app --network hearthgate-dmz "$WHOAMI" >/dev/null
	if ui_claim "$(home ps -q hearthgate)"; then pass "the fresh install is claimed with its new setup code"; else fail "the fresh install is claimed with its new setup code"; fi
	says "the wizard's first step offers a restore" "/setup/restore" "$(ui_get /setup/vps)"

	# A wrong passphrase: refused in the UI, nothing written.
	rc=$(restore_post "$BK" "not-the-$BK_PASS" "$RUN/restore-wrong.html")
	text=$(page_text "$RUN/restore-wrong.html")
	if [ "$rc" = 422 ]; then pass "a wrong passphrase is refused ($rc)"; else fail "a wrong passphrase is refused ($rc)"; fi
	says "the refusal says the passphrase is wrong" "passphrase is not the one" "$text"
	says "the refusal says nothing was written" "Nothing was written." "$text"
	if [ "$(vol_sum "$HOME_VOL_WG" wg0.conf)" = "$(printf '' | sha256)" ]; then pass "after the refusal home has no wg0.conf"; else fail "after the refusal home has no wg0.conf"; fi

	# The right passphrase opens it and asks; still nothing is written.
	rc=$(restore_post "$BK" "$BK_PASS" "$RUN/restore-open.html")
	ask=$(ui_get /setup/restore/confirm)
	if [ "$rc" = 303 ]; then pass "the right passphrase opens the backup ($rc)"; else fail "the right passphrase opens the backup ($rc)"; fi
	says "the page that asks shows the backup's date" "$(LC_ALL=C date -u '+%-d %b %Y,')" "$ask"
	says "the page that asks shows the backup's hostnames" "new.e2e.test" "$ask"
	if [ "$(vol_sum "$HOME_VOL_WG" wg0.conf)" = "$(printf '' | sha256)" ]; then pass "before the confirmation home has no wg0.conf"; else fail "before the confirmation home has no wg0.conf"; fi

	# Confirmed. Home's WireGuard picks up the restored files by itself, so the
	# edge's last handshake is taken before.
	hs_before=$(edge_handshake)
	rc=$(restore_confirm "$ask" "$RUN/restore.html")
	text=$(page_text "$RUN/restore.html")
	if [ "$rc" = 200 ] && grep -qF "are back" <<<"$text"; then pass "the backup restores through the wizard ($rc)"; else fail "the backup restores through the wizard ($rc)"; echo "$text" | cut -c1-300; fi
	refuse "the restore asks for no restart of home's WireGuard" grep -qF "restart wireguard" <<<"$text"
	if [ "$(vol_sum "$HOME_VOL_WG" wg0.conf)" = "$wg_before" ]; then pass "home's wg0.conf is the one from before, byte for byte"; else fail "home's wg0.conf is the one from before, byte for byte"; fi
	if vol_cat "$HOME_VOL_CADDY" caddy.json 2>/dev/null | grep -q new.e2e.test; then pass "caddy.json is written again with both apps"; else fail "caddy.json is written again with both apps"; fi
	if [ "$(ui_code /)" = 200 ] && ui_wait 10 /hostnames 'new\.e2e\.test'; then pass "the UI opens on the restored settings"; else fail "the UI opens on the restored settings"; fi

	# The tunnel comes back with the restored keys by itself: a container restart (about 8 s), then a handshake.
	hs_new=0
	for _ in $(seq 1 45); do
		hs=$(edge_handshake)
		if [ "${hs:-0}" -gt "${hs_before:-0}" ] 2>/dev/null; then hs_new=1; break; fi
		sleep 2
	done
	if [ "$hs_new" = 1 ]; then pass "the edge sees a new handshake from the restored home"; else fail "the edge sees a new handshake from the restored home"; home logs --tail 15 wireguard 2>&1 || true; fi
	if fetch_ok app.e2e.test 90 && fetch_ok new.e2e.test 30; then pass "both apps answer through the edge again"; else fail "both apps answer through the edge again"; home logs --tail 15 caddy 2>&1 || true; fi

	# The edge was not reinstalled.
	if [ "$(edge_sums)" = "$edge_files_before" ]; then pass "the edge's files are unchanged (not reinstalled)"; else fail "the edge's files are unchanged"; diff <(echo "$edge_files_before") <(edge_sums) || true; fi
	if [ "$(edge_started)" = "$edge_started_before" ]; then pass "no edge container was restarted"; else fail "no edge container was restarted"; diff <(echo "$edge_started_before") <(edge_started) || true; fi
fi
