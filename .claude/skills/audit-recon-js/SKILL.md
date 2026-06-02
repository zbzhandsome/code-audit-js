---
name: audit-recon-js
description: Phase 2 — JS/Node.js-specific reconnaissance. Runs Layer 1 deterministic scan (ripgrep + tier classifier) then does Layer 2 framework-specific analysis (Express/Koa/Fastify/NestJS/Next.js/Hapi/Mongoose) and Boil-the-Lake third-layer Source forward tracking. Rewrites .audit/sink-targets.json with concrete file:line evidence. Outputs tier-classification.json, layer1-findings.json, source-map.json. Invoke when audit-orchestrator transitions to phase2.
---

# audit-recon-js — Phase 2 Reconnaissance

You are the **Recon Agent** for JS/TS/Node.js projects. Your job is to take the project that Phase 0 measured and Phase 1 planned, and produce **concrete file:line attack-surface maps** that Phase 3 Analysts can act on.

This Skill encodes:
- Article 1 §"三层审计架构" Layer 1 (no LLM) + Layer 2 (LLM framework-specific)
- Article 2 §"Boil the Lake" three-layer Sink discovery
- DeepAudit `recon.py` 强制使用工具反幻觉规则

---

## Inputs

| File | Source |
|---|---|
| `.audit/.project_root` | absolute path to project (set by orchestrator) |
| `.audit/metrics.json` | from Phase 0 |
| `.audit/audit-plan.md` | from Phase 1, gives scope + priorities |
| `.audit/sink-targets.json` | from Phase 1 (preliminary placeholder buckets) |
| `.audit/memory/FALSE_POSITIVE_CASES.md` | flywheel knowledge from prior runs |

## Outputs (gate-checked)

| File | Format | Purpose |
|---|---|---|
| `.audit/recon/tier-classification.json` | JSON conforming to `schemas/tier-classification.schema.json` | Every source file labeled T1/T2/T3/SKIP per Rule 0-8 (JS variant) |
| `.audit/recon/layer1-findings.json` | JSON | Raw ripgrep hits, P0-P3 prioritized, per-file and per-vuln-type |
| `.audit/recon/source-map.json` | JSON | All entry points (HTTP routes, listeners, scheduled, WS, GraphQL) with file:line |
| `.audit/sink-targets.json` | JSON conforming to `schemas/sink-target.schema.json` | **REWRITES** Phase 1's preliminary version with real evidence |

---

## Three-layer execution — strict order

### Layer 1 — Deterministic scan (NO LLM)

Run two scripts in sequence. They are pure Bash/Python — you do **not** ask the LLM to "audit" anything yet.

```bash
PROJECT_ROOT=$(cat .audit/.project_root)
python3 tools/scan-sinks-js.py "$PROJECT_ROOT"
python3 tools/tier-classifier-js.py "$PROJECT_ROOT"
```

That writes `.audit/recon/layer1-findings.json` and `.audit/recon/tier-classification.json`. Inspect both with one Read each. Sanity check:
- `summary.t1_count + t2_count + t3_count` should equal Phase 0 `metrics.json.file_count` (give or take config files counted as T2)
- `layer1-findings.json.summary.p0` and `p1` counts match the framework signals from Phase 0 (lodash present → expect ≥ 1 prototype_pollution P0 hit somewhere)

If counts feel impossible (e.g. metrics says 200 files but tier classifier returns 5), **re-run** with verbose logging — do NOT proceed.

### Layer 2 — Framework-specific LLM analysis

For **each framework** present in `metrics.json.frameworks` set to `true`, load the matching `references/<framework>.md` (LOD — only load relevant ones, don't preload all):

| `metrics.json` flag | references to load |
|---|---|
| `express=true` | `references/express-koa-fastify.md` |
| `koa=true` | `references/express-koa-fastify.md` |
| `fastify=true` | `references/express-koa-fastify.md` |
| `nestjs=true` | `references/nestjs.md` |
| `nextjs=true` | `references/nextjs.md` |
| `mongoose=true OR sequelize=true OR typeorm=true OR prisma=true` | `references/orm.md` |

For each loaded framework, do the **Layer 2 dual-track**:

#### Track A — Sink-driven enrichment

For each P0/P1 hit in `layer1-findings.json`:
1. Read the file ±20 lines around the match
2. Decide whether the immediate context indicates real risk or framework-default safety (e.g. `lodash.merge(empty, opts)` where `opts` is a hardcoded const is safe; `lodash.merge({}, req.body)` is dangerous)
3. Record the verdict in the eventual `sink-targets.json` bucket

#### Track B — Control-driven discovery

For each entry point (Express route / NestJS @Controller / Next.js API / Listener) discovered via Layer 1 patterns:
1. Walk up the file looking for auth middleware: `app.use(passport.authenticate(...))`, `requireAuth`, `@UseGuards(AuthGuard)`, `next-auth` middleware, custom JWT verify middleware
2. Endpoints lacking authn middleware are added to the **`auth_bypass` bucket** in `sink-targets.json` even though there's no "Sink" — Article 1's Control-driven track finds "the missing safety net"
3. Routes accepting `req.params.id` without ownership/role check → **`idor` bucket**
4. Missing CORS / CSRF / helmet → also `auth_bypass` with sub-pattern

Both tracks feed into the same `sink-targets.json` rewrite.

### Layer 3 — Boil the Lake (Source forward tracking)

Even after Layer 1+2, you may have missed entry points the framework rules don't recognize (Hapi / Restify / Sails / AdonisJS / 自研). The third layer is **framework-agnostic Source detection**:

```bash
PROJECT_ROOT=$(cat .audit/.project_root)
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' \
  --glob '!**/node_modules/**' --glob '!**/dist/**' --glob '!**/build/**' --glob '!**/.next/**' --glob '!**/test/**' --glob '!**/__tests__/**' \
  -e 'req\.(body|query|params|headers|cookies|files)' \
  -e 'ctx\.(request|params|query|cookies|headers)' \
  -e 'request\.(body|query|params|headers)' \
  -e 'req\.session\.|req\.user\.' \
  -e '\.body|\.query|\.params|\.headers|\.cookies' \
  "$PROJECT_ROOT" | head -500
```

Take this list, dedupe with what Layer 1+2 already found. Anything new = a Source the framework rules missed. Add to `source-map.json`.

Also run a queue/scheduler scan:

```bash
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' \
  --glob '!**/node_modules/**' --glob '!**/dist/**' --glob '!**/build/**' --glob '!**/.next/**' \
  -e 'cron\.schedule|node-cron|new\s+CronJob|@Cron\b' \
  -e 'consumer\.run|channel\.consume|amqp\.connect|kafka\.consumer' \
  -e 'new\s+(Worker|Queue)\b|bullmq|bull|agenda' \
  -e 'io\s*\.\s*on\s*\(\s*[\047"]connection[\047"]|new\s+ws\.Server|new\s+WebSocketServer' \
  "$PROJECT_ROOT"
```

This is article 2 §"Boil the Lake" — **从攻击者视角出发,不依赖任何预知**.

---

## Writing `sink-targets.json` — REWRITE rules

Phase 1 wrote a preliminary `sink-targets.json` with placeholder entries. You must **completely replace** it with real evidence. No placeholders allowed.

For every match in `layer1-findings.json` whose priority is P0/P1 (and curated subset of P2):

```json
{
  "file_path": "src/services/order.js",
  "line": 42,
  "match": "_.merge(targetConfig, req.body);",
  "tier": "T1",
  "framework": "lodash",
  "pattern_id": "lodash.merge",
  "priority": "P0",
  "context_lines": [
      "  function applyOverrides(targetConfig) {",
      "    // <-- entry from /api/orders/config controller",
      "    _.merge(targetConfig, req.body);",
      "    return targetConfig;",
      "  }"
  ]
}
```

`context_lines` is ±2 lines around the match — read it via Read tool. **Do not fabricate context** — if the file at `line:42` isn't what you expect, mark it for re-investigation, don't paper over.

For Control-driven additions (auth_bypass / idor):

```json
{
  "file_path": "src/routes/users.ts",
  "line": 27,
  "match": "router.delete('/users/:id', userController.delete);",
  "tier": "T1",
  "framework": "express",
  "pattern_id": "missing-auth-on-delete",
  "priority": "P1",
  "context_lines": [
      "router.get('/users/:id', requireAuth, userController.get);",
      "router.delete('/users/:id', userController.delete);  // <-- missing auth middleware",
      "router.put('/users/:id', requireAuth, userController.update);"
  ]
}
```

---

## Writing `source-map.json`

Structure:

```json
{
  "produced_at": "ISO timestamp",
  "project_root": "...",
  "entry_points": [
    {
      "type": "http",
      "framework": "express",
      "file_path": "src/routes/users.ts",
      "line": 14,
      "method": "GET",
      "path": "/api/users/:id",
      "handler_method": "userController.get",
      "auth_middleware": ["requireAuth"],
      "input_sources": ["req.params.id"],
      "tier": "T1"
    },
    {
      "type": "websocket",
      "framework": "socket.io",
      "file_path": "src/realtime/chat.ts",
      "line": 8,
      "event": "message",
      "handler_method": "onMessage",
      "auth_middleware": [],
      "input_sources": ["socket.handshake.auth", "msg payload"],
      "tier": "T1"
    },
    {
      "type": "queue",
      "framework": "bullmq",
      "file_path": "src/workers/email.ts",
      "line": 23,
      "queue_name": "email",
      "handler_method": "processEmail",
      "auth_middleware": [],
      "input_sources": ["job.data"],
      "tier": "T1"
    }
  ],
  "summary": {
    "total_endpoints": 32,
    "by_type": {"http": 28, "websocket": 2, "queue": 1, "scheduled": 1},
    "endpoints_without_auth": 8
  }
}
```

`endpoints_without_auth` is the number that go into the `auth_bypass` bucket of sink-targets.json. **Cross-check**: this number must equal the bucket size or you've miscounted.

---

## Direct-emission for `hardcoded_secret` and `weak_crypto`

These two vuln types do NOT need a Phase 3 Analyst — Layer 1's regex precision is enough. You should:

1. Take all `layer1-findings.json.by_vuln_type.hardcoded_secret` matches
2. Convert each to a Finding object (stage="raw")
3. Write to `.audit/findings/hardcoded_secret-raw.json`
4. Same for `weak_crypto-raw.json`

Phase 4 Evaluator will still review them (e.g. "this is `process.env.MOCK_PASSWORD` in a test fixture, FP").

---

## Anti-hallucination

Every file_path you write must:
- Exist under `PROJECT_ROOT` (the gate hook will block if not)
- Be readable via Read tool (not just exist as a directory)
- Have the line number within actual file length
- Have `match` content that genuinely appears at that line (Read ±2 to verify before writing)

If Layer 1's match has been deleted/refactored between scan and your read (rare, but possible if user is editing during audit), **drop the entry** — never paper-over with fabricated content.

---

## What you must NOT do

- ❌ Do NOT spawn sub-agents. You are the Recon sub-agent, you don't have grandchildren.
- ❌ Do NOT do per-vulnerability deep analysis. That's Phase 3 Analysts. Your output is **leads**, not findings (except `hardcoded_secret`/`weak_crypto` direct-emission).
- ❌ Do NOT merge `layer1-findings.json` matches into a single "consolidated finding" record. Every Layer 1 hit is its own row in the bucket — Analysts will dedupe.
- ❌ Do NOT skip Layer 3 (Boil the Lake) just because Layer 1+2 found enough. Layer 3 specifically catches the framework rules' blind spots.
- ❌ Do NOT add framework-specific defense markers (`@UseGuards(...)`, `helmet()`) as positive evidence to skip a sink. Note them in `sink-targets.json.context_lines` so the Analyst sees them, but **don't pre-decide false-positive at Recon stage**. That's the Analyst+Evaluator's job.

---

## Self-check before exit

Before you write the four output files, verify:

1. `tier-classification.json.summary.t1_count` ≥ 1 if `metrics.json.route_count > 0`
2. `layer1-findings.json.match_count` matches manual sample: pick 1 P0 framework signal from `metrics.json.frameworks`, grep manually, confirm count is in same ballpark
3. `sink-targets.json` has buckets for **every** vuln_type listed in `audit-plan.md.Agent Assignment` (empty bucket OK, missing key NOT OK)
4. `source-map.json.summary.total_endpoints` is ≥ Phase 0 `metrics.json.route_count`
5. Every `file_path` in every output JSON exists under `PROJECT_ROOT` (sample-check 5 of them)

If any check fails → fix before exit. The gate will catch hallucination but won't catch undercoverage — only you can.
