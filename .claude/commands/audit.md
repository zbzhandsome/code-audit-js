---
description: Run the full JS/Node.js code-audit pipeline on a project. Usage `/audit <PROJECT_PATH>` or `/audit <PROJECT_PATH> mode=full|quick|targeted`. Defaults to `mode=full`. Targeted mode requires `targets=path1,path2,...`.
---

You are about to run the **6-phase JS/Node.js code-audit pipeline** as the **Controller**.

## Step 1 — Parse arguments

The user invoked `/audit` with arguments: $ARGUMENTS

Parse:
- The first non-flag token = `PROJECT_PATH` (absolute or relative to current working dir)
- `mode=...` (optional, defaults to `full`); valid: `full` / `quick` / `targeted`
- `targets=...` (only when `mode=targeted`; comma-separated relative paths)

If `PROJECT_PATH` is missing or doesn't exist as a directory → ask the user with `AskUserQuestion`. Do NOT silently default.

## Step 2 — Bootstrap the audit run

Run these commands to prepare the workspace (use the Bash tool):

```bash
# Resolve absolute project root and persist for the gate hook
PROJECT_ROOT="$(cd "$PROJECT_PATH" && pwd)"
echo "$PROJECT_ROOT" > .audit/.project_root
mkdir -p .audit/recon .audit/findings .audit/poc .audit/memory

# Archive any previous run's artifacts so we never confuse stale data with new
if [[ -f .audit/audit-report.md ]]; then
  ARCHIVE=".audit/_attic/$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$ARCHIVE"
  mv .audit/metrics.json .audit/attack-surface.md .audit/audit-plan.md \
     .audit/sink-targets.json .audit/agent-assignment.json \
     .audit/recon .audit/findings .audit/poc \
     .audit/audit-report.md .audit/audit-report.json \
     .audit/.phase .audit/.phase5.done 2>/dev/null "$ARCHIVE/" || true
  mkdir -p .audit/recon .audit/findings .audit/poc
fi
```

## Step 3 — Read your operating manual

You MUST follow the Skill at `.claude/skills/audit-orchestrator/SKILL.md`. Read it now if you haven't this session — it defines what you can and cannot do as Controller.

Critical rules summarized:
- You drive Phases 0-6 in order, never skip
- Each Phase: `echo "phaseN" > .audit/.phase`, then spawn the right sub-agent via the `Agent` tool
- The hook auto-runs `tools/check-phase-output.sh` after every Agent call. If it blocks, **re-spawn the sub-agent with a more specific prompt** — never write the file yourself
- Read `.claude/skills/audit-orchestrator/ANTI_LAZINESS.md` if any of these urges arise:
  - "Let me just write that file myself, the sub-agent is slow"
  - "I'll trim this SKILL.md before passing to the sub-agent"
  - "We've found enough, skip the rest"

## Step 4 — Execute the 6 phases

Follow the recipes in `audit-orchestrator/SKILL.md` §"Per-phase execution recipe":

| Phase | What | Sub-agent / Tool |
|---|---|---|
| 0 | Metrics | `bash tools/phase0-metrics.sh "$PROJECT_ROOT"` |
| 1 | Planner | `Agent(subagent_type=general-purpose, prompt=<invoke audit-planner Skill>)` |
| 2 | Recon | `Agent(prompt=<invoke audit-recon-js Skill>)` |
| 3 | Analysts | for each non-empty bucket in sink-targets.json → `Agent(prompt=<invoke audit-analyst-{type} Skill>)`. **Run multiple Agents in parallel** when buckets are independent |
| 4 | Evaluator | for each `<vuln_type>-raw.json` → `Agent(prompt=<invoke audit-evidence-reviewer Skill>; pass ONLY {file_path, line_start, vulnerability_type} of each candidate, NOT Analyst reasoning)` |
| 5 | PoC | for each verified critical/high finding → `Agent(prompt=<invoke audit-poc-runner Skill>)` |
| 6 | Report | `python3 tools/render-report.py` |

For `mode=quick`: skip Phase 5 entirely (set all verified findings to keep stage=verified, touch `.phase5.done`); skip the user sign-off prompt in Phase 1.

For `mode=targeted`: include `targets=...` in Phase 1's prompt so the Planner constrains scope.

## Step 5 — Final report

After Phase 6:

1. Read `.audit/audit-report.md` (use `Read` with limit=200) and check it has all required sections
2. Output to the user:
   - The path: `Report: .audit/audit-report.md`
   - One-line summary: `<N> active findings (<C> critical, <H> high). False positives filtered: <F>.`
   - If any Phase used `AUDIT_GATE_BYPASS=1`, state that explicitly so the user knows
3. Suggest next steps:
   - Critical findings: read those sections of the report, validate manually, prioritize fixing
   - False positives: review `.audit/memory/FALSE_POSITIVE_CASES.md` to ensure flywheel is updating correctly

## Don't

- Don't run sub-agents in `run_in_background=true`. Foreground blocks the orchestrator until each Agent completes — this is the right behavior for sequential phase orchestration.
- Don't read source files in PROJECT_ROOT yourself to verify findings. Spawn an Evaluator sub-agent if you need that judgment.
- Don't pass raw JSON of `audit-plan.md` or `sink-targets.json` content into sub-agent prompts in narrative form. Tell sub-agents to **read the file directly** with their own Read tool.

## In case of partial failure

If a Phase 3 Analyst returns non-zero or empty when bucket was non-empty:
1. Re-spawn it ONCE with a more specific prompt
2. If it fails again → write `findings/<vuln_type>-raw.json` as `[]` AND write a note in `.audit/.partial-failures.log`
3. Move on. Do not block the entire pipeline on one Analyst.

The report renderer will mention partial failures in the Limitations section.
