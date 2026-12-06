# Hostile input (plan C § Verification): values that would break out of a
# rendered file, posted through the UI's own forms, are refused, and home's
# wg0.conf and the edge's nginx.conf stay the same byte for byte: on disk, in
# the UI's edge download, and after an Apply attempt.

echo "== Hostile input through the UI"
# sums: home's wg0.conf and rules in the volume, the edge's nginx.conf on the
# VPS, and the nginx.conf the UI would give for the VPS now.
sums() {
	local dl="$RUN/hostile.tar.gz" x="$RUN/hostile"
	rm -rf "$x"; mkdir -p "$x"
	ui_download /edge/bundle "$dl" >/dev/null
	tar -xzf "$dl" -C "$x" 2>/dev/null || true
	echo "home wg0.conf $(vol_sum "$HOME_VOL_WG" wg0.conf)"
	echo "home rules $(vol_sum "$HOME_VOL_WG" home-noflush.rules)"
	echo "edge nginx.conf $(sha256sum <"$EDGE_DIR/nginx/nginx.conf" | cut -d' ' -f1)"
	echo "download nginx.conf $(sha256sum <"$x/nginx/nginx.conf" 2>/dev/null | cut -d' ' -f1)"
	echo "download wg0.conf $(sha256sum <"$x/wireguard/wg0.conf" 2>/dev/null | cut -d' ' -f1)"
}
before=$(sums)

# hostile <description> <page> <action> [form values...]: refused unless the
# answer is the redirect a saved form gets.
hostile() {
	local d=$1 page=$2 action=$3 rc
	shift 3
	rc=$(ui_post "$page" "$action" "$@")
	case $rc in
		303) fail "refused: $d (saved)" ;;
		4??) pass "refused: $d ($rc)" ;;
		*) fail "refused: $d (got $rc)" ;;
	esac
}
nl=$'\n'
hostile "a target with a shell command" /hostnames/new /hostnames/add --data-urlencode hostname=evil.e2e.test --data-urlencode 'target=e2e-app:80;reboot'
hostile "a hostname that closes a block" /hostnames/new /hostnames/add --data-urlencode "hostname=evil.e2e.test${nl}}" --data-urlencode target=e2e-app:80
hostile "a hostname with a quote" /hostnames/new /hostnames/add --data-urlencode 'hostname=evil".e2e.test' --data-urlencode target=e2e-app:80
hostile "a target that is a URL" /hostnames/new /hostnames/add --data-urlencode hostname=evil.e2e.test --data-urlencode 'target=http://e2e-app:80/'
hostile "an agent target that ends nginx's server block" /agents/new /agents/add --data-urlencode name=evil --data-urlencode 'target=x:80; } server { listen 22' --data-urlencode port=45810
hostile "an agent name with a newline" /agents/new /agents/add --data-urlencode "name=evil${nl}x" --data-urlencode target=e2e-app:80 --data-urlencode port=45811
hostile "an agent port outside the range" /agents/new /agents/add --data-urlencode name=evil --data-urlencode target=e2e-app:80 --data-urlencode port=22
hostile "a certificate email with a quote" /settings /settings/tls --data-urlencode ca=letsencrypt --data-urlencode 'email=a@b.example"}'

if ui_wait 6 /review 'Nothing to apply'; then pass "nothing hostile was saved: Review has nothing to apply"; else fail "nothing hostile was saved: Review has nothing to apply"; ui_text /review | cut -c1-300; fi
rc=$(ui_post /review /apply --data-urlencode "hash=$(ui_field /review hash)")
after=$(sums)
if [ "$before" = "$after" ] && ! grep -qE ' (e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855)?$' <<<"$before"; then
	pass "home wg0.conf and the edge nginx.conf are unchanged byte for byte (Apply answered $rc)"
else
	fail "home wg0.conf and the edge nginx.conf are unchanged byte for byte"
	diff <(echo "$before") <(echo "$after") || true
fi
