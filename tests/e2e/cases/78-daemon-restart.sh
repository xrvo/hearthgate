# Step 4 (plan C § Verification): after a Docker daemon restart the web path
# and the tunnel come back by themselves (restart: unless-stopped; Compose's
# depends_on isn't applied then, so the containers start in any order).
#
# Opt-in: it restarts this host's Docker daemon, which stops every container
# on it, so it runs only with E2E_DAEMON_RESTART=1, using
# E2E_DAEMON_RESTART_CMD (default: sudo systemctl restart docker). Otherwise
# it records a skip. Needs case 70 (SSH_OK=1). tests/e2e/dind.sh runs it in a
# Docker-in-Docker sandbox, restarting only the sandbox's own dockerd.

echo "== A Docker daemon restart"
if [ "${E2E_DAEMON_RESTART:-0}" != 1 ]; then
	skip "a Docker daemon restart (opt-in: E2E_DAEMON_RESTART=1 restarts this host's Docker and every container on it)"
elif [ "${SSH_OK:-0}" != 1 ]; then
	skip "a Docker daemon restart (needs case 70's SSH-installed edge)"
else
	# CY3: the restart counts only if it really stopped the containers: Hearthgate's start time changes.
	hg_started() { docker inspect -f '{{.State.StartedAt}}' "$(home ps -q hearthgate 2>/dev/null)" 2>/dev/null || true; }
	before=$(hg_started)
	# The stand-ins for the user's own apps (cases 10/70 and 72) run with no
	# restart policy; give them the one an app is expected to have.
	docker update --restart unless-stopped e2e-app e2e-agent >/dev/null 2>&1 || true
	sh -c "${E2E_DAEMON_RESTART_CMD:-sudo systemctl restart docker}" || true
	for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 2; done
	for _ in $(seq 1 30); do after=$(hg_started); [ -n "$after" ] && [ "$after" != "$before" ] && break; sleep 2; done
	if [ -n "$before" ] && [ -n "$after" ] && [ "$after" != "$before" ]; then pass "the Docker daemon restarted (Hearthgate started again at $after)"; else fail "the Docker daemon restarted (Hearthgate's start time $before, now ${after:-unknown})"; fi
	up=0
	for _ in $(seq 1 60); do
		hs=$(edge_hs)
		[ "${hs:-0}" -gt 0 ] 2>/dev/null && { up=1; break; }
		sleep 2
	done
	if [ "$up" = 1 ]; then pass "the tunnel comes back after the daemon restart"; else fail "the tunnel comes back after the daemon restart"; fi
	if ce2_fetch_ok app.e2e.test 120; then pass "the web path comes back: app.e2e.test answers"; else fail "the web path comes back: app.e2e.test answers"; fi
	if ui_wait 60 /login 'name="password"' && ui_signin; then pass "the UI answers and signs in again"; else fail "the UI answers and signs in again"; fi
fi
