#!/usr/bin/env bash
# tools/check-phase-output.sh — JS variant
#
# Anti-laziness gate. Runs as PostToolUse hook after every Agent (sub-agent) call,
# plus at Stop. Refuses to advance if a Phase's expected output files are missing,
# empty, or contain hallucinated file paths.
#
# Reads which Phase we're in from .audit/.phase (set by the orchestrator).
# Exits 0 = pass, 2 = block.
#
# Bypass for emergencies: AUDIT_GATE_BYPASS=1 (logs to .audit/.bypassed)
set -u

AUDIT_DIR=".audit"
PHASE_FILE="${AUDIT_DIR}/.phase"
LOG_FILE="${AUDIT_DIR}/.gate.log"

if [[ ! -f "$PHASE_FILE" ]]; then
  exit 0
fi

PHASE="$(cat "$PHASE_FILE" 2>/dev/null || echo "unknown")"

if [[ "${AUDIT_GATE_BYPASS:-0}" == "1" ]]; then
  mkdir -p "$AUDIT_DIR"
  printf '[%s] phase=%s BYPASSED by AUDIT_GATE_BYPASS=1\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PHASE" >> "$AUDIT_DIR/.bypassed"
  exit 0
fi

mkdir -p "$AUDIT_DIR"
log() { printf '[%s] phase=%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PHASE" "$*" >> "$LOG_FILE"; }
fail() {
  log "BLOCK: $*"
  printf '[gate:%s] BLOCKED: %s\n' "$PHASE" "$*" >&2
  printf '\nFix the missing artifact and retry. To bypass intentionally: AUDIT_GATE_BYPASS=1\n' >&2
  exit 2
}

require_file() {
  local f="$1" min_bytes="${2:-1}"
  [[ -f "$f" ]] || fail "expected output file missing: $f"
  local size
  size="$(wc -c < "$f" 2>/dev/null | tr -d ' ')"
  [[ -n "$size" && "$size" -ge "$min_bytes" ]] \
    || fail "output file too small (<${min_bytes} bytes): $f"
}

require_json_nonempty() {
  local f="$1" path="$2"
  command -v jq >/dev/null 2>&1 || { log "jq not installed, skipping deep JSON check on $f"; return 0; }
  jq -e "$path | length > 0" "$f" >/dev/null 2>&1 \
    || fail "JSON path '$path' missing or empty in: $f"
}

# Anti-hallucination: every finding's file_path must point to a real file
# under PROJECT_ROOT (written by the orchestrator into .audit/.project_root).
require_findings_grounded() {
  local f="$1"
  command -v jq >/dev/null 2>&1 || return 0
  local project_root=""
  if [[ -f "$AUDIT_DIR/.project_root" ]]; then
    project_root="$(cat "$AUDIT_DIR/.project_root")"
  fi
  if [[ -z "$project_root" || ! -d "$project_root" ]]; then
    log "no project_root set, skipping ground-truth check on $f"
    return 0
  fi

  local count
  count="$(jq 'length' "$f" 2>/dev/null || echo 0)"
  [[ "$count" -gt 0 ]] || return 0

  local i=0
  local missing=()
  while [[ $i -lt $count ]]; do
    local rel
    rel="$(jq -r ".[$i].file_path // empty" "$f" 2>/dev/null)"
    if [[ -n "$rel" && ! -f "$project_root/$rel" ]]; then
      missing+=("$rel")
    fi
    i=$((i + 1))
  done

  if [[ ${#missing[@]} -gt 0 ]]; then
    fail "hallucinated file paths in $f (not present under $project_root): ${missing[*]:0:5}"
  fi
}

case "$PHASE" in

  phase0)
    require_file "$AUDIT_DIR/metrics.json" 50
    command -v jq >/dev/null 2>&1 && {
      jq -e '.loc and .file_count' "$AUDIT_DIR/metrics.json" >/dev/null 2>&1 \
        || fail "metrics.json missing required fields (loc, file_count)"
    }
    ;;

  phase1)
    require_file "$AUDIT_DIR/attack-surface.md" 200
    require_file "$AUDIT_DIR/audit-plan.md" 200
    require_file "$AUDIT_DIR/sink-targets.json" 50
    require_json_nonempty "$AUDIT_DIR/sink-targets.json" '.buckets'
    ;;

  phase2)
    require_file "$AUDIT_DIR/recon/tier-classification.json" 50
    require_json_nonempty "$AUDIT_DIR/recon/tier-classification.json" '.files'
    require_file "$AUDIT_DIR/recon/source-map.json" 10
    [[ -f "$AUDIT_DIR/recon/layer1-findings.json" ]] \
      || fail "recon/layer1-findings.json missing"
    ;;

  phase3)
    local_vt=""
    if [[ -f "$AUDIT_DIR/.phase3-active" ]]; then
      local_vt="$(cat "$AUDIT_DIR/.phase3-active")"
    fi
    if [[ -n "$local_vt" ]]; then
      f="$AUDIT_DIR/findings/${local_vt}-raw.json"
      require_file "$f" 2
      command -v jq >/dev/null 2>&1 && jq -e 'type == "array"' "$f" >/dev/null 2>&1 \
        || fail "$f must be a JSON array"
      require_findings_grounded "$f"
    else
      shopt -s nullglob
      raws=("$AUDIT_DIR"/findings/*-raw.json)
      [[ ${#raws[@]} -gt 0 ]] || fail "no Phase 3 raw findings produced"
      for f in "${raws[@]}"; do require_findings_grounded "$f"; done
    fi
    ;;

  phase4)
    shopt -s nullglob
    verifieds=("$AUDIT_DIR"/findings/*-verified.json)
    [[ ${#verifieds[@]} -gt 0 ]] || fail "no Phase 4 verified findings produced (Evaluator skipped?)"
    for f in "${verifieds[@]}"; do
      require_file "$f" 2
      require_findings_grounded "$f"
    done
    ;;

  phase5)
    [[ -f "$AUDIT_DIR/.phase5.done" ]] \
      || fail "expected marker missing: $AUDIT_DIR/.phase5.done (Phase 5 PoC runner did not finish)"
    ;;

  phase6)
    require_file "$AUDIT_DIR/audit-report.md" 500
    ;;

  *)
    log "unknown phase '$PHASE', no gate check"
    ;;
esac

log "PASS"
exit 0
