#!/usr/bin/env bash
# Smoke test for server/index.ts (ARCH-C2 API contract).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${ARCH_C2_SMOKE_PORT:-18787}"
TMP="$(mktemp -d)"
LOG="$TMP/server.log"
SERVER_PID=""

cleanup() {
  local rc=$?
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
  exit "$rc"
}
trap cleanup EXIT INT TERM

fail() {
  echo "FAIL: $*" >&2
  if [[ -f "$LOG" ]]; then
    echo "--- server log ---" >&2
    cat "$LOG" >&2
  fi
  exit 1
}

cd "$ROOT"

# Hermetic Hermes cron fixtures: the smoke server never reads or mutates the real
# $HERMES_HOME/cron/jobs.json or invokes the real hermes binary. The home is named
# "host" so the pod discovery (<dirname HERMES_HOME>/pods/*) finds the pod fixture.
FAKE_HERMES_HOME="$TMP/host"
FAKE_HERMES_ARGV="$TMP/hermes-argv.log"
mkdir -p "$FAKE_HERMES_HOME/cron"
cat > "$FAKE_HERMES_HOME/cron/jobs.json" <<'JSON'
{
  "jobs": [
    {
      "id": "job-smoke-arch-c2",
      "name": "arch-c2-smoke-health",
      "schedule": {"kind": "cron", "expr": "0 9 * * *", "display": "0 9 * * *"},
      "script": "arch-c2-smoke-health.sh",
      "no_agent": true,
      "enabled": true,
      "state": "scheduled",
      "last_run_at": null,
      "next_run_at": null
    },
    {
      "id": "job-smoke-other",
      "name": "nightly-backup",
      "schedule": {"kind": "cron", "expr": "30 2 * * *", "display": "30 2 * * *"},
      "script": "backup.sh",
      "no_agent": true,
      "enabled": true,
      "state": "scheduled"
    }
  ]
}
JSON
# Host profile home: togglable through `hermes cron` with HERMES_HOME=<profile home>.
mkdir -p "$FAKE_HERMES_HOME/profiles/coder/cron"
cat > "$FAKE_HERMES_HOME/profiles/coder/cron/jobs.json" <<'JSON'
{
  "jobs": [
    {
      "id": "job-smoke-profile",
      "name": "vault-snapshot",
      "schedule": "0 22 * * *",
      "script": "snapshot.sh",
      "no_agent": true,
      "enabled": true,
      "state": "scheduled"
    }
  ]
}
JSON
# Pod home: listed read-only (its gateway runs inside the container).
mkdir -p "$TMP/pods/tokyo/cron"
cat > "$TMP/pods/tokyo/cron/jobs.json" <<'JSON'
{
  "jobs": [
    {
      "id": "job-smoke-pod",
      "name": "pod-heartbeat",
      "schedule": "*/15 * * * *",
      "script": "heartbeat.sh",
      "no_agent": true,
      "enabled": true,
      "state": "scheduled"
    }
  ]
}
JSON
cat > "$TMP/fake-hermes" <<'PY'
#!/usr/bin/env python3
import json, os, sys
argv_file = os.environ["FAKE_HERMES_ARGV"]
with open(argv_file, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"argv": sys.argv[1:], "hermes_home": os.environ.get("HERMES_HOME")}) + "\n")
if len(sys.argv) != 4 or sys.argv[1] != "cron" or sys.argv[2] not in ("pause", "resume"):
    print("fake hermes: unsupported args: " + " ".join(sys.argv[1:]), file=sys.stderr)
    sys.exit(2)
jobs_path = os.path.join(os.environ["HERMES_HOME"], "cron", "jobs.json")
with open(jobs_path, encoding="utf-8") as fh:
    doc = json.load(fh)
jobs = doc["jobs"] if isinstance(doc, dict) else doc
if isinstance(jobs, dict):
    jobs = list(jobs.values())
verb, job_id = sys.argv[2], sys.argv[3]
for job in jobs:
    if job.get("id") == job_id:
        job["enabled"] = verb != "pause"
        job["state"] = "paused" if verb == "pause" else "scheduled"
with open(jobs_path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
print(f"{'Paused' if verb == 'pause' else 'Resumed'} job: {job_id}")
sys.exit(0)
PY
chmod +x "$TMP/fake-hermes"

HERMES_HOME="$FAKE_HERMES_HOME" HERMES_BIN="$TMP/fake-hermes" FAKE_HERMES_ARGV="$FAKE_HERMES_ARGV" \
  ARCH_C2_PODS_DIR="$TMP/pods" ARCH_C2_PORT="$PORT" node server/index.ts >"$LOG" 2>&1 &
SERVER_PID=$!

BASE="http://127.0.0.1:${PORT}"
READY_CODE=""
for _ in $(seq 1 80); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    fail "server exited before becoming ready"
  fi
  READY_CODE="$(curl -s -o "$TMP/health.json" -w '%{http_code}' "$BASE/api/health" || true)"
  if [[ "$READY_CODE" == "200" ]]; then
    break
  fi
  sleep 0.25
done

[[ "$READY_CODE" == "200" ]] || fail "/api/health never returned 200 (last: ${READY_CODE:-none})"
echo "PASS /api/health 200"

# 1. Unauthorized request without token -> 401.
UNAUTH_CODE="$(curl -s -o "$TMP/unauth.json" -w '%{http_code}' "$BASE/api/overview" || true)"
[[ "$UNAUTH_CODE" == "401" ]] || fail "unauthorized /api/overview expected 401, got $UNAUTH_CODE"
python3 - "$TMP/unauth.json" <<'PY' || fail "unauthorized body missing error=unauthorized"
import json, sys
body = json.load(open(sys.argv[1]))
if body.get("error") != "unauthorized":
    raise SystemExit(1)
PY
echo "PASS unauthorized /api/overview 401"

# 2. Session without token -> 200, token present.
SESSION_CODE="$(curl -s -o "$TMP/session.json" -w '%{http_code}' "$BASE/api/session" || true)"
[[ "$SESSION_CODE" == "200" ]] || fail "/api/session expected 200, got $SESSION_CODE"
TOKEN="$(python3 - "$TMP/session.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1]))
token = body.get("token", "")
if not isinstance(token, str) or len(token) != 64:
    raise SystemExit("bad token")
print(token)
PY
)" || fail "/api/session did not return a 64-char hex token"
echo "PASS /api/session 200"

# 3. Token-authenticated overview -> 200.
OVERVIEW_CODE="$(curl -s -o "$TMP/overview.json" -w '%{http_code}' \
  -H "x-arch-c2-token: $TOKEN" "$BASE/api/overview" || true)"
[[ "$OVERVIEW_CODE" == "200" ]] || fail "token-authed /api/overview expected 200, got $OVERVIEW_CODE"
python3 - "$TMP/overview.json" <<'PY' || fail "/api/overview body missing status/health"
import json, sys
body = json.load(open(sys.argv[1]))
if not isinstance(body.get("status"), dict) or not isinstance(body.get("health"), dict):
    raise SystemExit(1)
PY
echo "PASS token-authed /api/overview 200"

# 3b. Token-authenticated services -> 200 with failed/timers/boot shape.
SERVICES_CODE="$(curl -s -o "$TMP/services.json" -w '%{http_code}' \
  -H "x-arch-c2-token: $TOKEN" "$BASE/api/services" || true)"
[[ "$SERVICES_CODE" == "200" ]] || fail "token-authed /api/services expected 200, got $SERVICES_CODE"
python3 - "$TMP/services.json" <<'PY' || fail "/api/services body missing failed/timers/boot"
import json, sys
body = json.load(open(sys.argv[1]))
if not isinstance(body.get("failed"), list) or not isinstance(body.get("timers"), list):
    raise SystemExit("failed/timers")
boot = body.get("boot")
if not isinstance(boot, dict) or not isinstance(boot.get("units"), list):
    raise SystemExit("boot.units")
if not isinstance(boot.get("count"), int) or not isinstance(boot.get("total_memory_bytes"), int):
    raise SystemExit("boot totals")
if boot["count"] != len(boot["units"]):
    raise SystemExit("boot count mismatch")
for unit in boot["units"]:
    if unit.get("scope") not in ("system", "user"):
        raise SystemExit("bad scope")
    if not isinstance(unit.get("unit"), str) or not isinstance(unit.get("state"), str):
        raise SystemExit("bad unit/state")
    if not isinstance(unit.get("description"), str):
        raise SystemExit("bad description")
    mem = unit.get("memory_bytes")
    if mem is not None and (not isinstance(mem, int) or isinstance(mem, bool) or mem < 0):
        raise SystemExit("bad memory_bytes")
PY
echo "PASS token-authed /api/services 200"

# 4. Bad Host header -> 403 forbidden_host.
BAD_HOST_CODE="$(curl -s -o "$TMP/host.json" -w '%{http_code}' \
  -H 'Host: evil.test' "$BASE/api/health" || true)"
[[ "$BAD_HOST_CODE" == "403" ]] || fail "bad Host expected 403, got $BAD_HOST_CODE"
python3 - "$TMP/host.json" <<'PY' || fail "bad Host body missing error=forbidden_host"
import json, sys
body = json.load(open(sys.argv[1]))
if body.get("error") != "forbidden_host":
    raise SystemExit(1)
PY
echo "PASS bad Host 403"

# 5. Hyprland config-editor actions: strict validation before any CLI call.
post_action() {
  local payload="$1" out="$2"
  curl -s -o "$out" -w '%{http_code}' \
    -H "x-arch-c2-token: $TOKEN" -H 'Content-Type: application/json' \
    -X POST -d "$payload" "$BASE/api/action" || true
}

CODE="$(post_action '{"action":"hyprland.windowrule.add","address":"bogus","float":true}' "$TMP/rule_bad_addr.json")"
[[ "$CODE" == "400" ]] || fail "windowrule.add bad address expected 400, got $CODE"
python3 - "$TMP/rule_bad_addr.json" <<'PY' || fail "windowrule.add bad address body missing error=invalid_address"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "invalid_address":
    raise SystemExit(1)
PY
echo "PASS hyprland.windowrule.add bad address 400"

CODE="$(post_action '{"action":"hyprland.windowrule.add","address":"0xabc"}' "$TMP/rule_no_props.json")"
[[ "$CODE" == "400" ]] || fail "windowrule.add no props expected 400, got $CODE"
python3 - "$TMP/rule_no_props.json" <<'PY' || fail "windowrule.add no props body missing error=no_rule_props"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "no_rule_props":
    raise SystemExit(1)
PY
echo "PASS hyprland.windowrule.add no props 400"

CODE="$(post_action '{"action":"hyprland.windowrule.add","address":"0xabc","size":{"w":10,"h":700}}' "$TMP/rule_bad_size.json")"
[[ "$CODE" == "400" ]] || fail "windowrule.add bad size expected 400, got $CODE"
echo "PASS hyprland.windowrule.add bad size 400"

CODE="$(post_action '{"action":"hyprland.bind.set","line":1,"expect_raw":"x","mods":"SUPER","key":"K","dispatcher":"BAD NAME","arg":""}' "$TMP/bind_bad_dsp.json")"
[[ "$CODE" == "400" ]] || fail "bind.set bad dispatcher expected 400, got $CODE"
python3 - "$TMP/bind_bad_dsp.json" <<'PY' || fail "bind.set bad dispatcher body missing error=invalid_dispatcher"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "invalid_dispatcher":
    raise SystemExit(1)
PY
echo "PASS hyprland.bind.set bad dispatcher 400"

CODE="$(post_action '{"action":"hyprland.bind.set","line":1,"expect_raw":"a\nb","mods":"SUPER","key":"K","dispatcher":"window.kill","arg":""}' "$TMP/bind_bad_raw.json")"
[[ "$CODE" == "400" ]] || fail "bind.set newline expect_raw expected 400, got $CODE"
echo "PASS hyprland.bind.set control chars 400"

# 6. Valid-shaped editor actions reach the CLI and refuse cleanly (no write).
CODE="$(post_action '{"action":"hyprland.windowrule.add","address":"0xdeadbeefdeadbeef","float":true}' "$TMP/rule_missing_client.json")"
[[ "$CODE" == "200" ]] || fail "windowrule.add missing client expected 200 envelope, got $CODE"
python3 - "$TMP/rule_missing_client.json" <<'PY' || fail "windowrule.add missing client should be envelope ok:true with data.ok:false and no write"
import json, sys
body = json.load(open(sys.argv[1]))
data = body.get("result", {}).get("data", {})
if body.get("ok") is not True or data.get("ok") is not False or data.get("changed") is not False:
    raise SystemExit(1)
PY
echo "PASS hyprland.windowrule.add missing client refuses without write"

CODE="$(post_action '{"action":"hyprland.bind.set","line":1,"expect_raw":"arch-c2-smoke-mismatch","mods":"SUPER","key":"K","dispatcher":"window.kill","arg":""}' "$TMP/bind_stale.json")"
[[ "$CODE" == "200" ]] || fail "bind.set stale expected 200 envelope, got $CODE"
python3 - "$TMP/bind_stale.json" <<'PY' || fail "bind.set stale should be envelope ok:true with data.ok:false and no write"
import json, sys
body = json.load(open(sys.argv[1]))
data = body.get("result", {}).get("data", {})
if body.get("ok") is not True or data.get("ok") is not False or data.get("changed") is not False:
    raise SystemExit(1)
PY
echo "PASS hyprland.bind.set stale refuses without write"

# 7. cron.toggle: allowlist + hermetic hermes spawn (fake HERMES_BIN).
CODE="$(post_action '{"action":"cron.toggle","id":"not-a-real-job","paused":true}' "$TMP/cron_unknown.json")"
[[ "$CODE" == "400" ]] || fail "cron.toggle unknown id expected 400, got $CODE"
python3 - "$TMP/cron_unknown.json" <<'PY' || fail "cron.toggle unknown id body missing error=unknown_cron_job"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "unknown_cron_job":
    raise SystemExit(1)
PY
echo "PASS cron.toggle unknown id 400"

CODE="$(post_action '{"action":"cron.toggle","id":"bad id!","paused":true}' "$TMP/cron_bad_id.json")"
[[ "$CODE" == "400" ]] || fail "cron.toggle malformed id expected 400, got $CODE"
python3 - "$TMP/cron_bad_id.json" <<'PY' || fail "cron.toggle malformed id body missing error=invalid_cron_id"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "invalid_cron_id":
    raise SystemExit(1)
PY
echo "PASS cron.toggle malformed id 400"

CODE="$(post_action '{"action":"cron.toggle","id":"job-smoke-arch-c2","paused":"yes"}' "$TMP/cron_bad_paused.json")"
[[ "$CODE" == "400" ]] || fail "cron.toggle non-boolean paused expected 400, got $CODE"
echo "PASS cron.toggle non-boolean paused 400"

[[ ! -s "$FAKE_HERMES_ARGV" ]] || fail "cron.toggle spawned hermes for rejected requests"

CODE="$(post_action '{"action":"cron.toggle","id":"job-smoke-arch-c2","paused":true}' "$TMP/cron_pause.json")"
[[ "$CODE" == "200" ]] || fail "cron.toggle pause expected 200, got $CODE"
python3 - "$TMP/cron_pause.json" <<'PY' || fail "cron.toggle pause body unexpected"
import json, sys
body = json.load(open(sys.argv[1]))
result = body.get("result") or {}
data = result.get("data") or {}
if body.get("ok") is not True or result.get("ok") is not True:
    raise SystemExit("envelope not ok")
if data.get("ok") is not True or data.get("id") != "job-smoke-arch-c2" or data.get("paused") is not True or data.get("changed") is not True:
    raise SystemExit("unexpected data: %r" % data)
if not isinstance(data.get("output"), str) or "Paused job" not in data.get("output"):
    raise SystemExit("missing output summary: %r" % data.get("output"))
PY
echo "PASS cron.toggle pause 200"

python3 - "$FAKE_HERMES_ARGV" "$FAKE_HERMES_HOME" <<'PY' || fail "cron.toggle did not spawn [cron, pause, job-smoke-arch-c2] in the default home"
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
if [r.get("argv") for r in rows] != [["cron", "pause", "job-smoke-arch-c2"]] or rows[0].get("hermes_home") != sys.argv[2]:
    raise SystemExit("unexpected argv log: %r" % rows)
PY
echo "PASS cron.toggle spawned hermes cron pause <id>"

python3 - "$FAKE_HERMES_HOME/cron/jobs.json" <<'PY' || fail "cron.toggle fixture jobs.json not updated"
import json, sys
jobs = json.load(open(sys.argv[1]))["jobs"]
job = next((j for j in jobs if j.get("id") == "job-smoke-arch-c2"), None)
if not job or job.get("enabled") is not False or job.get("state") != "paused":
    raise SystemExit("fixture unchanged: %r" % job)
PY
echo "PASS cron.toggle updated fixture jobs.json"

ROUTINES_CODE="$(curl -s -o "$TMP/routines.json" -w '%{http_code}' \
  -H "x-arch-c2-token: $TOKEN" "$BASE/api/routines" || true)"
[[ "$ROUTINES_CODE" == "200" ]] || fail "/api/routines after cron.toggle expected 200, got $ROUTINES_CODE"
python3 - "$TMP/routines.json" <<'PY' || fail "/api/routines did not reflect paused job"
import json, sys
body = json.load(open(sys.argv[1]))
jobs = (body.get("cron") or {}).get("jobs") or []
job = next((j for j in jobs if j.get("id") == "job-smoke-arch-c2"), None)
if not job or job.get("enabled") is not False or job.get("state") != "paused":
    raise SystemExit("routines cron not paused: %r" % job)
PY
echo "PASS /api/routines shows cron job paused"

# Repeat pause: already paused -> changed:false, no extra spawn.
CODE="$(post_action '{"action":"cron.toggle","id":"job-smoke-arch-c2","paused":true}' "$TMP/cron_pause_again.json")"
[[ "$CODE" == "200" ]] || fail "cron.toggle repeat pause expected 200, got $CODE"
python3 - "$TMP/cron_pause_again.json" "$FAKE_HERMES_ARGV" <<'PY' || fail "repeat pause should be changed:false with no extra spawn"
import json, sys
body = json.load(open(sys.argv[1]))
data = (body.get("result") or {}).get("data") or {}
rows = [json.loads(line) for line in open(sys.argv[2], encoding="utf-8") if line.strip()]
if body.get("ok") is not True or data.get("ok") is not True or data.get("changed") is not False:
    raise SystemExit("unexpected repeat data: %r" % data)
if len(rows) != 1:
    raise SystemExit("unexpected spawn count: %r" % rows)
PY
echo "PASS cron.toggle repeat pause is a no-op"

# Resume: spawns cron resume and flips the fixture back.
CODE="$(post_action '{"action":"cron.toggle","id":"job-smoke-arch-c2","paused":false}' "$TMP/cron_resume.json")"
[[ "$CODE" == "200" ]] || fail "cron.toggle resume expected 200, got $CODE"
python3 - "$TMP/cron_resume.json" "$FAKE_HERMES_ARGV" <<'PY' || fail "resume should spawn [cron, resume, id] and report changed:true"
import json, sys
body = json.load(open(sys.argv[1]))
data = (body.get("result") or {}).get("data") or {}
rows = [json.loads(line) for line in open(sys.argv[2], encoding="utf-8") if line.strip()]
if body.get("ok") is not True or data.get("ok") is not True or data.get("paused") is not False or data.get("changed") is not True:
    raise SystemExit("unexpected resume data: %r" % data)
if [r.get("argv") for r in rows] != [["cron", "pause", "job-smoke-arch-c2"], ["cron", "resume", "job-smoke-arch-c2"]]:
    raise SystemExit("unexpected argv log: %r" % rows)
PY
echo "PASS cron.toggle resume 200 + spawn [cron, resume, id]"

ROUTINES_CODE="$(curl -s -o "$TMP/routines_resumed.json" -w '%{http_code}' \
  -H "x-arch-c2-token: $TOKEN" "$BASE/api/routines" || true)"
[[ "$ROUTINES_CODE" == "200" ]] || fail "/api/routines after resume expected 200, got $ROUTINES_CODE"
python3 - "$TMP/routines_resumed.json" <<'PY' || fail "/api/routines did not reflect resumed job"
import json, sys
body = json.load(open(sys.argv[1]))
jobs = (body.get("cron") or {}).get("jobs") or []
job = next((j for j in jobs if j.get("id") == "job-smoke-arch-c2"), None)
if not job or job.get("enabled") is not True or job.get("state") != "scheduled":
    raise SystemExit("routines cron not resumed: %r" % job)
PY
echo "PASS /api/routines shows cron job resumed"

# Every Hermes cron store is listed: default home, host profiles, and (read-only)
# agent pods. The old arch-c2 name filter is gone.
python3 - "$TMP/routines_resumed.json" <<'PY' || fail "/api/routines did not list every cron store"
import json, sys
body = json.load(open(sys.argv[1]))
jobs = {j.get("id"): j for j in ((body.get("cron") or {}).get("jobs") or [])}
expect = {
    "job-smoke-arch-c2": ("default", True),
    "job-smoke-other": ("default", True),
    "job-smoke-profile": ("coder", True),
    "job-smoke-pod": ("pod:tokyo", False),
}
for job_id, (profile, togglable) in expect.items():
    job = jobs.get(job_id)
    if not job:
        raise SystemExit("missing job %s: %r" % (job_id, sorted(jobs)))
    if job.get("profile") != profile or job.get("togglable") is not togglable:
        raise SystemExit("job %s wrong source: %r" % (job_id, job))
PY
echo "PASS /api/routines lists default + profile + pod cron stores"

# Non-arch-c2 job in the default home toggles too.
CODE="$(post_action '{"action":"cron.toggle","id":"job-smoke-other","paused":true}' "$TMP/cron_other.json")"
[[ "$CODE" == "200" ]] || fail "cron.toggle non-arch-c2 job expected 200, got $CODE"
python3 - "$TMP/cron_other.json" "$FAKE_HERMES_ARGV" "$FAKE_HERMES_HOME" <<'PY' || fail "cron.toggle non-arch-c2 job unexpected"
import json, sys
body = json.load(open(sys.argv[1]))
data = (body.get("result") or {}).get("data") or {}
rows = [json.loads(line) for line in open(sys.argv[2], encoding="utf-8") if line.strip()]
if body.get("ok") is not True or data.get("ok") is not True or data.get("changed") is not True:
    raise SystemExit("unexpected data: %r" % data)
if data.get("profile") != "default":
    raise SystemExit("wrong profile: %r" % data)
last = rows[-1]
if last.get("argv") != ["cron", "pause", "job-smoke-other"] or last.get("hermes_home") != sys.argv[3]:
    raise SystemExit("unexpected spawn: %r" % last)
PY
echo "PASS cron.toggle non-arch-c2 job (default home)"

# Profile job: hermes runs with HERMES_HOME pointed at the profile home.
CODE="$(post_action '{"action":"cron.toggle","id":"job-smoke-profile","paused":true}' "$TMP/cron_profile.json")"
[[ "$CODE" == "200" ]] || fail "cron.toggle profile job expected 200, got $CODE"
python3 - "$TMP/cron_profile.json" "$FAKE_HERMES_ARGV" "$FAKE_HERMES_HOME/profiles/coder" <<'PY' || fail "cron.toggle profile job did not use the profile HERMES_HOME"
import json, sys
body = json.load(open(sys.argv[1]))
data = (body.get("result") or {}).get("data") or {}
rows = [json.loads(line) for line in open(sys.argv[2], encoding="utf-8") if line.strip()]
if body.get("ok") is not True or data.get("ok") is not True or data.get("changed") is not True:
    raise SystemExit("unexpected data: %r" % data)
if data.get("profile") != "coder":
    raise SystemExit("wrong profile: %r" % data)
last = rows[-1]
if last.get("argv") != ["cron", "pause", "job-smoke-profile"] or last.get("hermes_home") != sys.argv[3]:
    raise SystemExit("unexpected spawn: %r" % last)
PY
python3 - "$FAKE_HERMES_HOME/profiles/coder/cron/jobs.json" <<'PY' || fail "profile fixture jobs.json not updated"
import json, sys
job = next((j for j in json.load(open(sys.argv[1]))["jobs"] if j.get("id") == "job-smoke-profile"), None)
if not job or job.get("enabled") is not False or job.get("state") != "paused":
    raise SystemExit("profile fixture unchanged: %r" % job)
PY
echo "PASS cron.toggle profile job 200 + HERMES_HOME=profile home"

# Pod job: read-only, refused before any spawn.
SPAWNS_BEFORE="$(wc -l < "$FAKE_HERMES_ARGV")"
CODE="$(post_action '{"action":"cron.toggle","id":"job-smoke-pod","paused":true}' "$TMP/cron_pod.json")"
[[ "$CODE" == "400" ]] || fail "cron.toggle pod job expected 400, got $CODE"
python3 - "$TMP/cron_pod.json" <<'PY' || fail "cron.toggle pod job body missing error=cron_job_read_only"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "cron_job_read_only":
    raise SystemExit(1)
PY
[[ "$(wc -l < "$FAKE_HERMES_ARGV")" == "$SPAWNS_BEFORE" ]] || fail "cron.toggle pod job spawned hermes"
python3 - "$TMP/pods/tokyo/cron/jobs.json" <<'PY' || fail "pod fixture changed"
import json, sys
job = next((j for j in json.load(open(sys.argv[1]))["jobs"] if j.get("id") == "job-smoke-pod"), None)
if not job or job.get("enabled") is not True:
    raise SystemExit("pod fixture changed: %r" % job)
PY
echo "PASS cron.toggle pod job refused read-only"

ROUTINES_CODE="$(curl -s -o "$TMP/routines_all.json" -w '%{http_code}' \
  -H "x-arch-c2-token: $TOKEN" "$BASE/api/routines" || true)"
[[ "$ROUTINES_CODE" == "200" ]] || fail "/api/routines after multi-home toggles expected 200, got $ROUTINES_CODE"
python3 - "$TMP/routines_all.json" <<'PY' || fail "/api/routines did not reflect toggles across homes"
import json, sys
jobs = {j.get("id"): j for j in ((json.load(open(sys.argv[1])).get("cron") or {}).get("jobs") or [])}
if jobs.get("job-smoke-other", {}).get("enabled") is not False:
    raise SystemExit("default job not paused: %r" % jobs.get("job-smoke-other"))
if jobs.get("job-smoke-profile", {}).get("enabled") is not False:
    raise SystemExit("profile job not paused: %r" % jobs.get("job-smoke-profile"))
if jobs.get("job-smoke-pod", {}).get("enabled") is not True:
    raise SystemExit("pod job changed: %r" % jobs.get("job-smoke-pod"))
PY
echo "PASS /api/routines reflects toggles across homes"

# 8. containers.control: allowlist validation happens before any engine call
# (rejected payloads never invoke archctl / docker / podman). Positive-path ops
# are intentionally not run here: they would mutate the host's real containers.
CODE="$(post_action '{"action":"containers.control","engine":"lxc","container":"searxng","op":"pause"}' "$TMP/ct_bad_engine.json")"
[[ "$CODE" == "400" ]] || fail "containers.control bad engine expected 400, got $CODE"
python3 - "$TMP/ct_bad_engine.json" <<'PY' || fail "containers.control bad engine body missing error=invalid_engine"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "invalid_engine":
    raise SystemExit(1)
PY
echo "PASS containers.control bad engine 400"

CODE="$(post_action '{"action":"containers.control","engine":"podman","container":"searxng","op":"bogus"}' "$TMP/ct_bad_op.json")"
[[ "$CODE" == "400" ]] || fail "containers.control bogus op expected 400, got $CODE"
python3 - "$TMP/ct_bad_op.json" <<'PY' || fail "containers.control bogus op body missing error=invalid_op"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "invalid_op":
    raise SystemExit(1)
PY
echo "PASS containers.control bogus op 400"

# Remove/recreate is out of scope: it must be rejected as an op.
CODE="$(post_action '{"action":"containers.control","engine":"docker","container":"searxng","op":"rm"}' "$TMP/ct_rm.json")"
[[ "$CODE" == "400" ]] || fail "containers.control rm expected 400, got $CODE"
python3 - "$TMP/ct_rm.json" <<'PY' || fail "containers.control rm body missing error=invalid_op"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "invalid_op":
    raise SystemExit(1)
PY
echo "PASS containers.control remove op rejected 400"

CODE="$(post_action '{"action":"containers.control","engine":"podman","container":"bad name!","op":"pause"}' "$TMP/ct_bad_container.json")"
[[ "$CODE" == "400" ]] || fail "containers.control bad container expected 400, got $CODE"
python3 - "$TMP/ct_bad_container.json" <<'PY' || fail "containers.control bad container body missing error=invalid_container"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "invalid_container":
    raise SystemExit(1)
PY
echo "PASS containers.control bad container 400"

CODE="$(post_action '{"action":"containers.control","engine":"podman","container":"-leading","op":"pause"}' "$TMP/ct_bad_leading.json")"
[[ "$CODE" == "400" ]] || fail "containers.control leading dash expected 400, got $CODE"
echo "PASS containers.control leading dash 400"

CODE="$(post_action '{"action":"containers.control","engine":"podman","container":"searxng"}' "$TMP/ct_missing_op.json")"
[[ "$CODE" == "400" ]] || fail "containers.control missing op expected 400, got $CODE"
python3 - "$TMP/ct_missing_op.json" <<'PY' || fail "containers.control missing op body missing error=invalid_op"
import json, sys
if json.load(open(sys.argv[1])).get("error") != "invalid_op":
    raise SystemExit(1)
PY
echo "PASS containers.control missing op 400"

# Valid shape but a container no engine owns: archctl re-reads that engine's
# `ps -a` list and refuses before any mutating verb. Read-only and safe; also
# tolerant of a host without docker/podman (graceful failure envelope).
CODE="$(post_action '{"action":"containers.control","engine":"podman","container":"arch-c2-smoke-nonexistent","op":"pause"}' "$TMP/ct_missing_container.json")"
[[ "$CODE" == "200" ]] || fail "containers.control missing container expected 200 envelope, got $CODE"
python3 - "$TMP/ct_missing_container.json" <<'PY' || fail "containers.control missing container should refuse with envelope ok:true data.ok:false"
import json, sys
body = json.load(open(sys.argv[1]))
data = (body.get("result") or {}).get("data") or {}
if body.get("ok") is not True or data.get("ok") is not False:
    raise SystemExit("not a refusal envelope: %r" % body)
if data.get("exit_code") is not None or not data.get("error") or data.get("state_after") is not None:
    raise SystemExit("unexpected refusal data: %r" % data)
PY
echo "PASS containers.control nonexistent container refuses without engine op"

echo "server smoke: PASS"
