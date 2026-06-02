#!/usr/bin/env bash
# tools/docker-sandbox.sh — minimal hardened Node sandbox for Phase 5 PoC harnesses.
#
# Usage:
#   bash tools/docker-sandbox.sh <harness_dir> [<node_image_tag>]
#
# <harness_dir> must contain:
#   - harness.js      (the PoC harness — must `process.exit(0)` on triggered, non-zero otherwise)
#   - package.json    (optional; lists dependencies the harness needs)
#
# Hardening flags applied:
#   --network=none       — no outbound network
#   --read-only          — read-only rootfs
#   --tmpfs /tmp:rw,size=64m
#   --cap-drop=ALL       — drop every Linux capability
#   --security-opt=no-new-privileges
#   --pids-limit=128
#   --memory=512m --memory-swap=512m
#   --cpus=1
#
# Output: writes output.txt and result.json to <harness_dir>/.
set -euo pipefail

HARNESS_DIR="${1:-}"
NODE_IMAGE="${2:-node:20-alpine}"

[[ -z "$HARNESS_DIR" ]] && { echo "usage: $0 <harness_dir> [<node_image>]" >&2; exit 1; }
[[ -d "$HARNESS_DIR" ]] || { echo "not a directory: $HARNESS_DIR" >&2; exit 1; }
[[ -f "$HARNESS_DIR/harness.js" ]] || { echo "missing harness.js in $HARNESS_DIR" >&2; exit 1; }

HARNESS_DIR="$(cd "$HARNESS_DIR" && pwd)"

# If the harness has dependencies, install them OUTSIDE the network=none container first.
if [[ -f "$HARNESS_DIR/package.json" && ! -d "$HARNESS_DIR/node_modules" ]]; then
  echo "[sandbox] installing harness deps via host npm (one-shot, no network during run)" >&2
  ( cd "$HARNESS_DIR" && npm install --no-audit --no-fund --prefer-offline >/dev/null 2>&1 || \
    npm install --no-audit --no-fund >/dev/null 2>&1 || true )
fi

OUTFILE="$HARNESS_DIR/output.txt"
RESULT="$HARNESS_DIR/result.json"

set +e
docker run --rm \
  --network=none \
  --read-only \
  --tmpfs /tmp:rw,size=64m \
  --tmpfs /run:rw,size=8m \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --pids-limit=128 \
  --memory=512m --memory-swap=512m \
  --cpus=1 \
  -v "$HARNESS_DIR:/work:ro" \
  -w /work \
  --entrypoint "" \
  "$NODE_IMAGE" \
  node /work/harness.js > "$OUTFILE" 2>&1
EXIT_CODE=$?
set -e

# triggered = exit 0 by harness convention
if [[ $EXIT_CODE -eq 0 ]]; then
  TRIGGERED=true
else
  TRIGGERED=false
fi

python3 - "$EXIT_CODE" "$TRIGGERED" "$OUTFILE" > "$RESULT" <<'PY'
import json, sys, os
exit_code = int(sys.argv[1])
triggered = sys.argv[2] == "true"
out_path = sys.argv[3]
try:
    with open(out_path, "r", encoding="utf-8", errors="replace") as f:
        excerpt = f.read()[-2000:]
except OSError:
    excerpt = ""
print(json.dumps({
    "triggered": triggered,
    "exit_code": exit_code,
    "stdout_excerpt": excerpt,
    "sandbox": {
        "network": "none",
        "read_only": True,
        "cap_drop": "ALL",
        "no_new_privileges": True,
        "memory": "512m",
        "cpus": 1,
    }
}, indent=2, ensure_ascii=False))
PY

echo "[sandbox] exit=$EXIT_CODE triggered=$TRIGGERED -> $RESULT"
