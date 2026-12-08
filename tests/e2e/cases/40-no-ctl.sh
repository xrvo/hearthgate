# ctl is gone (plan C decision: the UI is the only way in): no ctl service in
# the compose file, no ctl program in the image or the source tree, and no
# ctl command in the code, templates or this test. Documentation is CD1's.

echo "== No ctl"
c=ctl   # kept apart so this file doesn't match its own search
refuse "docker-compose.yml has no $c service" grep -qE "^  $c:" "$ROOT/docker-compose.yml"
refuse "the source tree has no cmd/$c" test -e "$ROOT/cmd/$c"
refuse "the image has no $c program" docker run --rm --entrypoint "$c" hearthgate:e2e
# CY6: word edges spelled in POSIX classes, not \b, which BSD grep may not know.
w='([^[:alnum:]_]|$)'
left=$(grep -rnE "(run --rm( -T)? $c$w|--entrypoint $c$w|(^|[^[:alnum:]_])$c (init|apply|push|deploy|bundle|edge|status|check|rotate)$w)" \
	"$ROOT/docker-compose.yml" "$ROOT/Dockerfile" "$ROOT/cmd" "$ROOT/internal" "$ROOT/tests/e2e" \
	--include='*.go' --include='*.tmpl' --include='*.js' --include='*.css' --include='*.sh' --include='*.yml' --include=Dockerfile 2>/dev/null |
	grep -v '_test.go:' || true)
if [ -z "$left" ]; then pass "no $c command is left in code, templates, compose or the e2e"; else fail "no $c command is left in code, templates, compose or the e2e"; echo "$left" | head -5; fi
