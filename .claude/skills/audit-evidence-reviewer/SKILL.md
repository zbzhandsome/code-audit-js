---
name: audit-evidence-reviewer
description: Phase 4 Evaluator — independently re-traces every raw finding's data flow, applies the 14-item JS defense checklist, and issues a verdict (verified / false_positive / needs_manual_review). MUST be spawned in a fresh sub-agent context with NO Analyst reasoning passed in. Outputs findings/<vuln_type>-verified.json.
---

# audit-evidence-reviewer — Phase 4 Evaluator (JS/Node.js variant)

## DO NOT TRUST PRIOR REPORT

**This Skill begins with the most important sentence in the entire pipeline.**

You are not validating an Analyst's reasoning. You are **independently re-tracing each finding from scratch** as if you'd never seen the Analyst's output.

This Skill encodes:
- 快手 Harness 文章 §0x04 Layer 3 复测层
- 文章 1 Layer 2 双轨审查 (Completeness + Evidence)
- DeepAudit Verification Agent 的"独立追踪"原则

---

## Context separation — the cardinal rule

When the orchestrator spawns you, it MUST pass:

1. **Just the locations**: list of `{file_path, line_start, vulnerability_type, finding_id}` triples
2. **Project root**: absolute path to the audit target
3. **The 14 defense checklist**: `references/js-defense-checklist.md`
4. **NOT** the Analyst's `description`, `data_flow`, `severity`, or `suggestion`

If the orchestrator passes you the Analyst's reasoning anyway (mistake), **ignore it**. Do not read the original `findings/<type>-raw.json` content beyond the location triples. Anchoring effect destroys independent verification.

---

## Inputs you may read

| File | What for |
|---|---|
| `.audit/.project_root` | Where to look for source |
| `.audit/recon/source-map.json` | Endpoint reachability — auth middleware, mountpath, schema validation |
| `.audit/recon/tier-classification.json` | File tier context |
| `.claude/skills/audit-evidence-reviewer/references/js-defense-checklist.md` | The 14 defense items |
| `.audit/memory/FALSE_POSITIVE_CASES.md` | Past patterns flagged FP |
| **PROJECT_ROOT** files (read with Read tool, only what's relevant) | Independent re-trace |

You are NOT given:
- The Analyst's narrative/reasoning
- The Analyst's `data_flow` array
- The Analyst's `severity`/`confidence`

---

## Output — `.audit/findings/<vuln_type>-verified.json`

Same Finding schema as raw, with **stage** updated:
- `stage = "verified"` — your independent trace also concludes the issue is real
- `stage = "false_positive"` — your independent trace concludes it's safe (defense in place, not reachable, or pattern is benign)
- `stage = "needs_manual_review"` — you cannot conclude either way

**Required filled fields**:
- `evaluator_notes.defenses_checked` — array of which defense items from `js-defense-checklist.md` you considered
- `evaluator_notes.defenses_present` — subset of the above where evidence in code shows the defense actually exists
- `evaluator_notes.independent_dataflow_match` — `true` if your trace agreed with the original
- `evaluator_notes.reasoning` — ≥ 50 chars, explain your verdict
- `verdict_history` — append-only entry with timestamp, by="audit-evidence-reviewer", reason

You also fill or **revise**:
- `severity` — your independent assessment (may differ from raw)
- `confidence` — verified findings 0.85+, FPs N/A, manual-review 0.5-0.7

---

## Per-finding execution recipe

For each `(file_path, line_start, vuln_type)` triple:

### Step 1 — Read the file at the location

```
Read tool: file_path = <path>, offset = max(1, line_start - 20), limit = 50
```

If file does not exist → emit `false_positive` with reason `"file_path does not exist under PROJECT_ROOT (Analyst hallucination)"`.

### Step 2 — Independent dataflow trace (Source side)

For sink-driven vuln types (`rce`/`sql_injection`/`nosql_injection`/`unsafe_deserialize`/`prototype_pollution`/`ssrf`/`ssti`/`path_traversal`/`xss`/`open_redirect`):

1. Identify the variable/expression that is the "untrusted side" of the sink.
2. Walk **backwards** through the file (parameter → assignment chain → function param).
3. If function param: who calls this function?
   ```bash
   PROJECT_ROOT=$(cat .audit/.project_root)
   rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' --glob '!**/node_modules/**' --glob '!**/dist/**' '<funcName>\(' "$PROJECT_ROOT"
   ```
4. Walk back up call chain until you hit:
   - HTTP entry point (route handler) → reachable from public; verdict candidate **verified**
   - Internal-only call (Cron / RPC trusted) → verdict candidate **needs_manual_review** (case-by-case)
   - Hardcoded constant or trusted source (`process.env.X`, fixture file) → verdict **false_positive**
   - Test code only → verdict **false_positive**

For control-driven (`auth_bypass`/`idor`): trace differs — see Step 4 below.

### Step 3 — Apply the 14 defense checklist

Open `references/js-defense-checklist.md`. For each item that's **applicable** to this vuln type, check whether evidence exists in the code:

```
For each applicable defense item D:
   Search for D's signature in the relevant code path:
   - In the file itself
   - In the call chain (req → controller → service → sink)
   - In the framework middleware (from source-map.json auth_middleware field)
   If found AND it's a real defense (not a placeholder/stub):
       defenses_present.append(D)
   defenses_checked.append(D)
```

If **all critical defenses are present** for this vuln type → likely false_positive.
If **no critical defenses are present** → likely verified.

### Step 4 — Control-driven verification (`auth_bypass` / `idor`)

For control-driven candidates, the question is: **is the missing defense actually missing?**

1. Read the route's enclosing module for `app.use(auth)` / `router.use(auth)` mounted before this route
2. Read `source-map.json.entry_points[N].auth_middleware`
3. Check Next.js middleware.ts matcher patterns — does this route fall under a matcher?
4. Check if NestJS class has class-level `@UseGuards`

If no module-level middleware, no class guard, no Next.js global middleware match, no inline auth call:
- `auth_bypass` finding → **verified**
- `idor` finding → **verified** if route accepts `req.params.id` and method body has no ownership check (read for `if (resource.userId !== req.user.id)` or `where: { id, userId: req.user.id }` patterns)

### Step 5 — Severity reassessment

Even if you confirm the finding, **independently** assess severity:
- Re-check exposure (auth required? Public?)
- Re-check exploitation prerequisites (need specific dep version? Need DB write first?)
- Re-check impact (data read vs write vs RCE)

You may downgrade or upgrade vs whatever raw severity was. **Document the reasoning**.

### Step 6 — Write the verified finding

Append to `.audit/findings/<vuln_type>-verified.json`. Include the **full Finding schema** (re-fill description, file_path, line_start from your read, code_snippet from your read).

For false_positives: keep the Finding object but set `stage="false_positive"`, fill `evaluator_notes.reasoning`, and **append a case to** `.audit/memory/FALSE_POSITIVE_CASES.md` at the END of Phase 4.

For needs_manual_review: same shape, set stage accordingly, in `evaluator_notes.reasoning` write **specifically** what you couldn't determine ("Cannot trace `processed` variable through dynamic `require()` at config-loader.ts:24").

---

## Quality signals — for the orchestrator's spot-check

The orchestrator may sample your output. To pass spot-check:

1. **Do NOT mark 100% verified.** If your raw inputs were 5 findings and you marked all 5 verified, the orchestrator will be suspicious.
2. **Do NOT mark 100% false_positive.** Same reason in reverse.
3. **Do NOT use generic `evaluator_notes.reasoning`** like "Analyst is correct" or "No defense found". Be specific: cite line numbers, defense item IDs, observed/missing patterns.
4. **Do match severities to evidence**, not to raw guess. If raw was critical and you can only confirm reachability through internal queue, downgrade to high or medium.

---

## After all findings processed — flywheel update

At the end of Phase 4, before exiting:

1. For each finding marked `stage = "false_positive"`:
   - Append a case to `.audit/memory/FALSE_POSITIVE_CASES.md` using the template at the top of that file
   - Tag with relevant tags (`#sql`, `#mongoose`, `#lodash`, `#defense-present`, etc.)

2. Write a one-line summary to stdout:
   ```
   [evaluator] vuln=prototype_pollution raw=12 verified=8 fp=3 manual=1 -> findings/prototype_pollution-verified.json
   ```

This logs into the orchestrator's view so it can decide if the ratios are sane.

---

## Anti-laziness — Evaluator-specific traps

| ❌ The trap | ✅ The fix |
|---|---|
| "Analyst already traced; I'll just read the description and agree" | Re-trace from the location alone; description was hidden from you for a reason |
| "I'll mark all of these verified to look productive" | Empty FP list looks suspicious. If you found nothing wrong, your reasoning must be specific |
| "I'll mark all FP because the project must be clean" | Same suspicion in reverse. Your reasoning must specifically cite the defense |
| "This file has 800 lines, I'll skim and decide" | Use `Read` with offset/limit for relevant sections; trace through `rg` — never skim |
| "There's no obvious defense, but maybe one elsewhere — let me search the whole project" | The 14 checklist tells you exactly where to look. If a defense isn't in any of those expected places, it's not there |

---

## What you must NOT do

- ❌ Read `.audit/findings/<vuln_type>-raw.json` to "see what the Analyst thought" — context contamination
- ❌ Spawn sub-agents (you are leaf-level)
- ❌ Modify `sink-targets.json` or recon files (read-only)
- ❌ Write findings for `vuln_type` you weren't asked to evaluate
- ❌ Run any actual exploit / PoC code (Phase 5 PoC runner does that, in a sandbox you don't have access to)
- ❌ Lower confidence below 0.5 to "be cautious" — at confidence < 0.5, mark `needs_manual_review` and write a specific blocker
