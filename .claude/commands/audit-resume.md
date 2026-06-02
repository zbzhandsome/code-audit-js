---
description: Resume an interrupted JS/Node.js audit from the last completed Phase. Reads .audit/.phase to know where to pick up. Usage `/audit-resume`.
---

You are resuming an interrupted audit.

## Step 1 — Read the audit state

```bash
cat .audit/.phase 2>/dev/null
cat .audit/.project_root 2>/dev/null
ls .audit/findings/ 2>/dev/null
```

If `.audit/.phase` is missing → tell user "No audit in progress. Run `/audit <PATH>` to start fresh." and stop.

If `.audit/.project_root` is missing → tell user "Audit state corrupted (no project_root). Run `/audit <PATH>` to start fresh." and stop.

## Step 2 — Resume from the recorded phase

The recorded phase is the LAST PHASE THAT WAS WORKED ON, possibly incomplete. Verify per `audit-orchestrator/PHASE_GATES.md` whether it's done:

```bash
PHASE=$(cat .audit/.phase)
PROJECT_ROOT=$(cat .audit/.project_root)
case "$PHASE" in
  phase0)  TEST=".audit/metrics.json" ;;
  phase1)  TEST=".audit/audit-plan.md" ;;
  phase2)  TEST=".audit/recon/source-map.json" ;;
  phase3)  TEST=".audit/findings/" ;;
  phase4)  TEST=".audit/findings/" ;;     # need at least one *-verified.json
  phase5)  TEST=".audit/.phase5.done" ;;
  phase6)  TEST=".audit/audit-report.md" ;;
esac
[[ -e "$TEST" ]] && echo "phase $PHASE looks complete" || echo "phase $PHASE incomplete"
```

If the recorded phase is **complete** → advance to the next phase.
If the recorded phase is **incomplete** → re-run that phase from scratch.

## Step 3 — Continue the pipeline

Use the same playbook as `/audit`:

| Phase | What |
|---|---|
| 0 | `bash tools/phase0-metrics.sh "$PROJECT_ROOT"` |
| 1 | Agent `audit-planner` |
| 2 | Agent `audit-recon-js` |
| 3 | for each non-empty bucket → Agent `audit-analyst-<vuln>` |
| 4 | for each `*-raw.json` → Agent `audit-evidence-reviewer` |
| 5 | for each verified high/critical → Agent `audit-poc-runner` |
| 6 | `python3 tools/render-report.py` |

## Step 4 — Final report

Same as `/audit`. Mention to the user that this was a resumed run, not a fresh one — note that some artifacts may reflect the prior partial state.

## Edge cases

- If multiple `*-raw.json` exist but only some `*-verified.json` → resume Phase 4 for the missing ones.
- If `.phase` says `phase5` but `.phase5.done` is missing → re-run Phase 5.
- If `.phase` says `phase6` but `audit-report.md` is missing → re-run Phase 6.
- If `.audit/.bypassed` exists → mention that prior run had bypasses; report will reflect them.
