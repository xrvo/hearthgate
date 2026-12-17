# Shared by tests/e2e/run.sh and every file in tests/e2e/cases/. Sourced, not run.
#
# Results: pass, fail, refuse, says, skip.
# Stacks:  home (docker compose in $WORK), edge (docker compose in $EDGE_DIR),
#          vol_cat, vol_sum, sha256, edge_unpack, wait_handshake.
# The UI:  ui_use, ui_ready, ui_claim, ui_signin, ui_code, ui_get, ui_text, ui_field,
#          ui_post, ui_post_loc, ui_download, ui_wait (an HTTP client that keeps a
#          session in a cookie jar, takes each form's CSRF token from the page
#          it is posted from, and sends the UI's own Origin).

PASS=${PASS:-0}
FAIL=${FAIL:-0}
SKIP=${SKIP:-0}
pass() { PASS=$((PASS + 1)); echo "  ok    $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL  $1"; }
skip() { SKIP=$((SKIP + 1)); echo "  skip  $1"; }
# refuse <description> <command...>: the command must fail.
refuse() { local d=$1; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else pass "$d"; fi; }
# says <description> <text> <output>: the output must contain the text (shows 300 characters of it if not).
says() { if grep -qF -- "$2" <<<"$3"; then pass "$1"; else fail "$1"; echo "$3" | tr -s ' \n' ' ' | cut -c1-300; fi; }

# Git Bash on Windows rewrites arguments that look like paths; turn that off
# and hand Docker a path it understands.
export MSYS_NO_PATHCONV=1
hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }

# ---------------------------------------------------------------------------
# The stacks

home() { (cd "$WORK" && docker compose -p "$HOME_PROJECT" "$@"); }
edge() { (cd "$EDGE_DIR" && docker compose -p "$EDGE_PROJECT" "$@"); }

# vol_cat <volume> <file>: a file in one of home's named volumes, read-only.
vol_cat() { docker run --rm -v "$1:/v:ro" "$ALPINE" cat "/v/$2"; }
# sha256: the SHA-256 of stdin, hex only. macOS has shasum, not
# sha256sum, unless GNU coreutils is installed; use whichever is there.
if command -v sha256sum >/dev/null 2>&1; then
	sha256() { sha256sum | cut -d' ' -f1; }
else
	sha256() { shasum -a 256 | cut -d' ' -f1; }
fi
# vol_sum <volume> <file>: its SHA-256 (that of nothing when it can't be read).
vol_sum() { vol_cat "$1" "$2" 2>/dev/null | sha256; }

# edge_unpack <archive>: what a user does on the VPS with the manual path's
# download: unpack it in the edge directory, keeping the archive's modes.
edge_unpack() { mkdir -p "$EDGE_DIR" && chmod 700 "$EDGE_DIR" && tar -xpzf "$1" -C "$EDGE_DIR"; }

# wait_handshake [seconds]: until the edge's WireGuard has a handshake.
wait_handshake() {
	local hs _
	for _ in $(seq 1 "$(( ${1:-60} / 2 ))"); do
		hs=$(edge exec -T wireguard wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}' | head -1 || true)
		[ "${hs:-0}" -gt 0 ] 2>/dev/null && return 0
		sleep 2
	done
	return 1
}

# ---------------------------------------------------------------------------
# The UI over HTTP

UI_PW=${UI_PW:-e2e-correct-horse-battery-staple}

# ui_use <base-url> <jar-file>: the UI and session the calls below use.
ui_use() { UI=$1; JAR=$(hostpath "$2"); }
_uc() { curl -sk --max-time 15 -c "$JAR" -b "$JAR" "$@"; }

# ui_code <path> [curl args]: GET (or the method in the args), print the status.
ui_code() { local p=$1; shift; _uc -o /dev/null -w '%{http_code}' "$@" "$UI$p" || true; }
# ui_get <path>: the page's HTML on one line.
ui_get() { { _uc "$UI$1" | tr '\r\n' '  '; } || true; }
# ui_text <path>: the page's text, tags stripped, spaces squeezed.
ui_text() { ui_get "$1" | sed 's/<[^>]*>/ /g' | tr -s ' ' || true; }
# ui_field <path-or-html> <name>: the value of the first <input name="name">
# on the page (or in the HTML given, when it starts with '<').
ui_field() {
	local html=$1
	[ "${html:0:1}" = "<" ] || html=$(ui_get "$1")
	{ grep -o "<input[^>]*name=\"$2\"[^>]*>" <<<"$html" | head -1 | sed -n 's/.*value="\([^"]*\)".*/\1/p'; } || true
}
# ui_download <path> <file>: save the response body; prints the status.
ui_download() { _uc -o "$(hostpath "$2")" -w '%{http_code}' "$UI$1" || true; }

# ui_post_loc <page> <action> [curl args]: POST to action the way a browser
# does from page: the page's CSRF token (and its config-hash, unless the args
# carry one), and the UI's Origin. Prints "<status> <Location>".
ui_post_loc() {
	local page=$1 action=$2 html csrf hash extra=()
	shift 2
	html=$(ui_get "$page")
	csrf=$(ui_field "$html" csrf)
	if ! grep -q -- 'config-hash=' <<<"$*"; then
		hash=$(ui_field "$html" config-hash)
		[ -n "$hash" ] && extra=(--data-urlencode "config-hash=$hash")
	fi
	_uc -o /dev/null -w '%{http_code} %header{location}' -X POST -H "Origin: $UI" \
		--data-urlencode "csrf=$csrf" "${extra[@]}" "$@" "$UI$action" || true
}
# ui_post <page> <action> [curl args]: ui_post_loc, the status only.
ui_post() { ui_post_loc "$@" | cut -d' ' -f1; }

# ui_wait <seconds> <path> <ERE>: poll the page until its HTML matches.
ui_wait() {
	local _
	for _ in $(seq 1 "$(( $1 / 2 ))"); do
		grep -qE -- "$3" <<<"$(ui_get "$2")" && return 0
		sleep 2
	done
	return 1
}

# ui_signin: a fresh session, signed in with $UI_PW.
ui_signin() {
	rm -f "$JAR"
	local csrf rc
	csrf=$(ui_field /login csrf)
	rc=$(_uc -o /dev/null -w '%{http_code}' -X POST -H "Origin: $UI" --data-urlencode "csrf=$csrf" \
		--data-urlencode "password=$UI_PW" "$UI/login" || true)
	[ "$rc" = 303 ] && [ "$(ui_code /password)" = 200 ] # / is the wizard until setup is done
}

# ui_ready [seconds]: until the UI completes a TLS request (any HTTP status),
# up to 60 s, or 180 s for the run's first wait: a cold Docker Desktop (the
# first image build, a new port forward) once took longer than a minute.
# After home is recreated, Docker Desktop's port forward can accept the
# connection and drop TLS for 30 s or more; on Linux the first try answers.
_ui_waited=
ui_ready() {
	local _ limit=${1:-60}
	[ -n "$_ui_waited" ] || [ -n "${1:-}" ] || limit=180
	_ui_waited=1
	for _ in $(seq 1 "$(( limit / 2 ))"); do
		curl -sk --max-time 5 -o /dev/null "$UI/" && return 0
		sleep 2
	done
	return 1
}

# ui_claim <container>: read the setup code from the container's log, choose
# $UI_PW with it, then sign in. Waits up to 60 s for the code, then for the UI
# to answer (ui_ready): every claim follows a fresh `home up -d`.
ui_claim() {
	[ -n "${1:-}" ] || return 1
	local logs code csrf rc _
	for _ in $(seq 1 30); do
		logs=$(docker logs "$1" 2>&1 || true)
		grep -q 'Setup code:' <<<"$logs" && break
		sleep 2
	done
	code=$(sed -n 's/.*Setup code: *//p' <<<"$logs" | tail -1 | tr -d '\r ')
	[ -n "$code" ] || return 1
	ui_ready || true
	rm -f "$JAR"
	csrf=$(ui_field /claim csrf)
	rc=$(_uc -o /dev/null -w '%{http_code}' -X POST -H "Origin: $UI" --data-urlencode "csrf=$csrf" \
		--data-urlencode "code=$code" --data-urlencode "password=$UI_PW" --data-urlencode "confirm=$UI_PW" "$UI/claim" || true)
	[ "$rc" = 303 ] && ui_signin
}
