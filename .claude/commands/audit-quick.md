---
description: Quick JS/Node.js code-audit (Phases 0-2 + 4 only, skip Phase 3 analysts and Phase 5 PoC). Use when you just want the attack-surface map and a Tier-classified file list. Usage `/audit-quick <PROJECT_PATH>`.
---

You are running a **Quick Audit**: only Phase 0 (metrics), Phase 1 (Planner), Phase 2 (Recon), and Phase 6 (Report). No Analysts, no Evaluator, no PoC.

This is for the user who wants:
- Attack surface map (`.audit/attack-surface.md`)
- Tier T1/T2/T3 classification (`.audit/recon/tier-classification.json`)
- Layer 1 deterministic sink hits (`.audit/recon/layer1-findings.json`)
- Source map of entry points (`.audit/recon/source-map.json`)

…without the deep Phase 3 LLM analysis. Useful for triage / pre-audit scoping.

## Step 1 — Parse arguments

The first non-flag token = `PROJECT_PATH`.

If missing or invalid → ask via `AskUserQuestion`.

## Step 2 — Bootstrap

Same as `/audit`:

```bash
PROJECT_ROOT="$(cd "$PROJECT_PATH" && pwd)"
echo "$PROJECT_ROOT" > .audit/.project_root
mkdir -p .audit/recon .audit/findings .audit/poc .audit/memory
```

Skip the archive step if no prior run; otherwise archive normally.

## Step 3 — Run Phases 0, 1, 2

```bash
echo "phase0" > .audit/.phase
bash tools/phase0-metrics.sh "$PROJECT_ROOT"
```

Then Phase 1 — `audit-planner` Skill via Agent. Pass `MODE=quick` so the planner does NOT call AskUserQuestion. **Note**: Phase 1's bucket placeholders are kept for the report (Phase 6 will mention "deep analysis skipped").

Then Phase 2 — `audit-recon-js` Skill via Agent.

## Step 4 — Skip Phase 3 / 4 / 5

```bash
mkdir -p .audit/findings
echo "phase5" > .audit/.phase
touch .audit/.phase5.done
```

## Step 5 — Phase 6 Report

```bash
echo "phase6" > .audit/.phase
python3 tools/render-report.py
```

The report will be light — mostly attack surface + Layer 1 hits — but useful as a triage doc.

## Step 6 — Tell user

Output:

```
Quick audit complete.
Report:        .audit/audit-report.md
Attack surface: .audit/attack-surface.md
Layer 1 hits:   .audit/recon/layer1-findings.json
Tier classes:   .audit/recon/tier-classification.json

Phase 3 (per-vuln analysts) and Phase 5 (PoC) were skipped by `/audit-quick`.
For full audit: /audit <PROJECT_PATH>
```
