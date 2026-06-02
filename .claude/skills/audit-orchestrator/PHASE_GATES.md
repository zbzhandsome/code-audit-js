# PHASE_GATES.md — 阶段间产出硬门禁 (JS/Node.js 版)

> What counts as "Phase N done". The gate script `tools/check-phase-output.sh` enforces these. This document is the spec the gate implements.

---

## Phase 0 — Metrics

**Required artifact**: `.audit/metrics.json`

**Required content**:
- `loc` (int) — total lines of JS/TS source
- `file_count` (int)
- `route_count` (int) — files matching Express/Koa/Fastify route, NestJS @Controller, Next.js API route
- `middleware_count` (int)
- `listener_count` (int) — Kafka/RabbitMQ/BullMQ/cron consumer files
- `websocket_count` (int) — socket.io / ws server files
- `service_count` (int) — `*Service`, `@Injectable`
- `model_count` (int) — Mongoose Schema / Sequelize define / TypeORM @Entity / Prisma model
- `frameworks` (object of bools) — express/koa/fastify/nestjs/hapi/nextjs/nuxt/restify/mongoose/sequelize/typeorm/prisma/knex/mysql/pg/ejs/handlebars/pug/nunjucks/lodash/node_serialize/funcster/serialize_javascript/vm2/jsonwebtoken/axios/got/node_fetch/typescript
- `complexity_score` (number) — heuristic 0-100, used by Planner

**Pass criteria**:
- File exists, ≥ 50 bytes
- All required fields present and non-null

---

## Phase 1 — Planner

**Required artifacts**:
- `.audit/attack-surface.md` — ASCII architecture diagram + endpoint counts
- `.audit/audit-plan.md` — explicit per-vuln-type Analyst assignment + budget
- `.audit/sink-targets.json` — Phase 1's preliminary sink candidates per vuln type
- `.audit/agent-assignment.json` — which Analysts to spawn in Phase 3, with budget

**Pass criteria**:
- `attack-surface.md` ≥ 200 bytes (a real diagram, not a stub)
- `audit-plan.md` ≥ 200 bytes
- `sink-targets.json` is valid JSON with `.buckets` object (may have empty buckets — that's fine for some vuln types in some projects)
- `agent-assignment.json` lists all Analysts that will run, each with input file references

**Sign-off rule**: For `MODE=full`, the Controller may invoke `AskUserQuestion` AFTER Phase 1 to let the user accept/modify the plan before Phase 2-5. For `MODE=quick`, no sign-off.

---

## Phase 2 — Recon

**Required artifacts**:
- `.audit/recon/tier-classification.json` — every source file classified T1/T2/T3/SKIP per Rule 0-8 (JS variant)
- `.audit/recon/layer1-findings.json` — ripgrep raw hits, P0-P3 prioritized, per-file and per-vuln-type
- `.audit/recon/source-map.json` — endpoints, entry points, framework-detected sources

**Pass criteria**:
- `tier-classification.json` is valid JSON, `.files` array non-empty
- `tier-classification.json` schema valid (matches `schemas/tier-classification.schema.json`)
- `source-map.json` exists (may be `{}` for non-web projects like CLI utilities)
- `layer1-findings.json` exists

**Updated**: After Phase 2, `sink-targets.json` is **rewritten** by Recon to reflect Layer 1 + Boil-the-Lake findings (replacing Phase 1's preliminary version).

---

## Phase 3 — Analysts (per vuln_type)

**Required artifacts**: For each vuln_type whose `sink-targets.json[buckets][<type>]` is non-empty, one file:
- `.audit/findings/<vuln_type>-raw.json` — JSON array of Finding objects with `stage="raw"`

**Pass criteria** (per file):
- Valid JSON, top level is array
- Each element conforms to `schemas/finding.schema.json`
- Every `file_path` in every finding is a real file under `PROJECT_ROOT` (gate ground-truth check)
- Every `code_snippet` is non-empty
- `confidence` is between 0 and 1 (raw findings typically 0.5-0.8)

**Empty array `[]` is valid**. A bucket of 30 candidates that all turned out to be safe legitimately produces 0 findings. The Controller's job is to spot-check by re-reading 1-2 candidate locations to confirm the Analyst really looked.

---

## Phase 4 — Evaluator

**Required artifacts**: For each `<vuln_type>-raw.json`, one file:
- `.audit/findings/<vuln_type>-verified.json` — JSON array, each Finding has `stage="verified"` OR `stage="false_positive"`

**Pass criteria**:
- Valid JSON, top level is array
- For each finding, `evaluator_notes` is filled with:
  - `defenses_checked` (which of the 14 JS defenses were considered)
  - `defenses_present` (which were actually found in the code)
  - `independent_dataflow_match` (boolean — did Evaluator's independent re-trace agree?)
  - `reasoning` (≥ 50 chars)
- Each finding has a `verdict_history` entry with the Evaluator's decision and timestamp

**Quality signal**: If Evaluator marked 100% as `verified`, that's suspicious — manually spot-check 2 random findings. If Evaluator marked 100% as `false_positive`, also suspicious — same spot-check.

---

## Phase 5 — PoC

**Required artifacts**:
- `.audit/.phase5.done` — marker file (touch'd by Controller after PoC runner finishes)
- For each Critical/High verified finding: `.audit/poc/<finding_id>/` directory containing:
  - `harness.js` (or `.ts`) — the fuzzing harness LLM wrote
  - `package.json` — minimal deps if any
  - `output.txt` — sandbox stdout/stderr
  - `result.json` — `{triggered, exit_code, stdout_excerpt, sandbox{...}}`
- `.audit/findings/<vuln_type>-confirmed.json` — full finding objects with `stage="confirmed"` or `stage="needs_manual_review"`, `poc` subobject filled

**Pass criteria**:
- `.phase5.done` exists
- Every confirmed finding has `poc.triggered = true` (otherwise stage must be `needs_manual_review`)
- Harness file exists for each PoC attempt
- Sandbox config used `network=none, read_only, cap_drop=ALL, no-new-privileges` (verified via `result.json.sandbox`)

**Skip rule**: Findings with severity in `[medium, low]` skip PoC by design. Stage stays at `verified`.

---

## Phase 6 — Report

**Required artifacts**:
- `.audit/audit-report.md` — full markdown report
- `.audit/audit-report.json` — same data, machine-consumable
- Updates to `.audit/memory/FALSE_POSITIVE_CASES.md` (one append per FP this run)
- Updates to `.audit/memory/POC_FAILURE_CASES.md` (one append per failed PoC)

**Pass criteria**:
- `audit-report.md` ≥ 500 bytes
- Contains sections: Executive Summary / Findings / Methodology / Limitations / Appendix
- Findings section reflects all `findings/*-confirmed.json` + `findings/*-verified.json` (medium/low)
- Memory files updated with at least timestamp + project_root header for the current run

---

## Bypass mechanism

Setting `AUDIT_GATE_BYPASS=1` env var causes the gate to log to `.audit/.bypassed` and pass. The final report **must mention every bypass that occurred**. Bypass is for users in emergencies, not Controllers in laziness — see `ANTI_LAZINESS.md`.
