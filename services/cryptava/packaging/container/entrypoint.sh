#!/bin/sh
# Enrol once (idempotent), then run. Configuration comes from CRYPTAVA_* variables.
#   CRYPTAVA_SERVER            console URL (required)
#   CRYPTAVA_NAME              unique agent name, e.g. mrdn-prod-dc1-$(NODE_NAME)
#   CRYPTAVA_PROVISION_KEY     admin API key (or "Bearer <token>") for one-step enrolment
#   CRYPTAVA_AGENT_ID + CRYPTAVA_ENROLLMENT_TOKEN   alternatively, a token from the console
#   CRYPTAVA_LOGIN_USER / CRYPTAVA_LOGIN_PASSWORD   sandbox only: log in to get a bearer
set -eu
if command -v cryptava >/dev/null 2>&1; then CV="cryptava"; else
  export PYTHONPATH="${PYTHONPATH:-/opt/cryptava}"; CV="python3 -m cryptava"; fi
STATE="${CRYPTAVA_STATE_DIR:-/var/lib/cryptava}"
mkdir -p "$STATE" && chmod 0700 "$STATE"

if [ ! -f "$STATE/identity.json" ]; then
  if [ -z "${CRYPTAVA_PROVISION_KEY:-}" ] && [ -n "${CRYPTAVA_LOGIN_USER:-}" ]; then
    echo "cryptava: signing in to ${CRYPTAVA_SERVER} as ${CRYPTAVA_LOGIN_USER} to enrol"
    # Retry only while the console is unreachable. A rejected login (401/403/423) is NOT
    # retried: every bad attempt counts toward the account lockout (8 failures lock the
    # account for 15 minutes), and seven agents retrying would keep the admin locked out.
    TOKEN=""
    for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
      OUT="$(python3 - <<'PY' || true
import json, os, urllib.error, urllib.request
req = urllib.request.Request(os.environ["CRYPTAVA_SERVER"].rstrip("/") + "/api/v1/auth/login",
    data=json.dumps({"username": os.environ["CRYPTAVA_LOGIN_USER"],
                     "password": os.environ.get("CRYPTAVA_LOGIN_PASSWORD", "")}).encode(),
    headers={"Content-Type": "application/json"}, method="POST")
try:
    print("TOKEN " + json.load(urllib.request.urlopen(req, timeout=15))["token"])
except urllib.error.HTTPError as exc:
    try:
        detail = json.load(exc).get("detail")
    except Exception:
        detail = None
    print(f"REJECTED {exc.code} {detail or exc.reason}" if exc.code in (400, 401, 403, 423, 429)
          else f"UNREACHABLE HTTP {exc.code}")
except Exception as exc:
    print(f"UNREACHABLE {exc}")
PY
)"
      case "$OUT" in
        TOKEN\ *) TOKEN="${OUT#TOKEN }"; break ;;
        REJECTED\ *)
          echo "cryptava: the console refused the login for '${CRYPTAVA_LOGIN_USER}': ${OUT#REJECTED }" >&2
          echo "cryptava: not retrying (each bad attempt counts toward the account lockout)." >&2
          echo "cryptava: fix CRYPTOSCAN_USERNAME / CRYPTOSCAN_PASSWORD in .env, then: bash sandbox/run_sandbox.sh agents" >&2
          echo "cryptava: locked out? bash sandbox/run_sandbox.sh admin status | admin unlock | admin set-password" >&2
          # idle instead of exiting: an exit would make Docker restart the container and try again
          while :; do sleep 3600; done ;;
      esac
      echo "cryptava: console not ready (attempt $attempt: ${OUT#UNREACHABLE }) — retrying in 10s"; sleep 10
    done
    [ -n "$TOKEN" ] || { echo "cryptava: could not reach the console" >&2; exit 3; }
    export CRYPTAVA_PROVISION_KEY="Bearer $TOKEN"
  fi
  if [ -n "${CRYPTAVA_AGENT_ID:-}" ]; then
    $CV enroll --agent-id "$CRYPTAVA_AGENT_ID"
  else
    $CV enroll --name "${CRYPTAVA_NAME:?set CRYPTAVA_NAME to a unique agent name}"
  fi
  unset CRYPTAVA_PROVISION_KEY
fi

if [ "$#" -gt 0 ]; then
  exec $CV "$@"
fi
exec $CV run
