---
name: audit-poc-runner
description: Phase 5 PoC runner — for each verified Critical/High finding, build a minimal Node.js fuzzing harness and execute it inside a hardened Docker sandbox. Confirms whether the vulnerability is dynamically triggerable, not just statically suspicious. Outputs findings/<vuln_type>-confirmed.json + .audit/poc/<finding_id>/.
---

# audit-poc-runner — Phase 5 PoC

You build **minimal Node.js fuzzing harnesses** that exercise the suspected sink and report whether it triggered. You run those harnesses in a hardened Docker sandbox via `tools/docker-sandbox.sh`. You do NOT modify the project under audit.

This Skill encodes:
- 文章 1 §"Layer 3 复测层" 通过实际跑通来去伪
- 快手 Harness 文章 §0x07 Sandbox 强约束(网络隔离 + 只读根目录 + cap drop)
- DeepAudit `poc_runner.py` 的 harness 模板

---

## When you run

The orchestrator spawns you in Phase 5, **only for findings with `stage="verified"` AND `severity in [critical, high]`**.

Each invocation handles ONE finding (do not batch — different vulns need different harnesses).

---

## Inputs

| Source | What |
|---|---|
| The verified finding object (passed in via prompt) | id, file_path, line_start, vulnerability_type, code_snippet, source, sink, data_flow |
| `.audit/.project_root` | absolute path |
| `.audit/recon/source-map.json` | so you know how the input enters |
| `.audit/memory/POC_FAILURE_CASES.md` | prior harness failure patterns |

---

## Outputs

| File | Format | Purpose |
|---|---|---|
| `.audit/poc/<finding_id>/harness.js` (or `.ts`) | Node.js | The PoC harness; `process.exit(0)` if vuln triggered, non-zero otherwise |
| `.audit/poc/<finding_id>/package.json` | JSON | Minimal deps (only what harness needs — `lodash`, `mongoose`, etc.) |
| `.audit/poc/<finding_id>/output.txt` | Text | Sandbox stdout/stderr (written by `docker-sandbox.sh`) |
| `.audit/poc/<finding_id>/result.json` | JSON | `{triggered, exit_code, stdout_excerpt, sandbox{...}}` (written by `docker-sandbox.sh`) |
| `.audit/findings/<vuln_type>-confirmed.json` | JSON array | Append confirmed findings (stage="confirmed" if `result.json.triggered=true`, else "needs_manual_review") |

---

## Per-finding execution recipe

### Step 1 — Build the harness directory

```bash
FID=<finding_id>
mkdir -p .audit/poc/$FID
```

### Step 2 — Pick a harness template by vuln_type

See `references/harness-templates.md` for full templates. Summary:

| vuln_type | Harness shape |
|---|---|
| `rce` | call the function/exported sink with a known-malicious payload (`'; touch /tmp/pwn ; #'`) and detect by side-effect or process spawn |
| `prototype_pollution` | call sink with `{__proto__: {polluted: true}}`, then check `({}).polluted === true` |
| `sql_injection` / `nosql_injection` | spawn a sqlite/mongo-memory-server, run sink with `' OR 1=1--` / `{$ne: ''}` payload, detect by row count |
| `unsafe_deserialize` | feed `_$$ND_FUNC$$_` payload (node-serialize) — detect by sentinel call |
| `ssti` | feed `<%= 7*7 %>` / `{{constructor.constructor('return process')()}}` payloads, detect by output contents |
| `path_traversal` | feed `../../../etc/passwd`-style path, detect by file read attempt or returned content |
| `ssrf` | host a small HTTP server in the harness, call sink with `http://127.0.0.1:<harness>/canary`, detect by hit |
| `open_redirect` | call sink with `https://evil.example.com/`, detect by Location header value |
| `regex_dos` | feed pathological string (e.g. `'a'.repeat(100000) + '!'`) and time-bound the call (>1s = triggered) |
| `auth_bypass` / `idor` | typically NOT PoC'd statically here — Phase 4 verifies via control flow. If the orchestrator did spawn a PoC, the harness simulates an HTTP request without auth and asserts non-401 |

### Step 3 — Mock the missing context

The hard part of a Node PoC: the sink lives inside a service that depends on `mongoose`, `db`, `req`, framework. Your harness must:

1. Import the **specific function/module** containing the sink — NOT the whole app
2. Mock the inputs (`req`, `db`, etc.) with the minimum object shape the function reads
3. Call the function with the malicious input
4. Assert whether the bad outcome happened

**Do not boot the whole project**. That's a hostile attack vector ratchet — it's slow, fragile, and the Mock surface is too big. Prefer:

```js
// harness.js
const fn = require('/work/PROJECT_REL/src/services/order.js').applyOverrides;
const target = {};
fn(target, { __proto__: { polluted: true } });
if (({}).polluted === true) {
  console.log('TRIGGERED: prototype pollution');
  process.exit(0);
} else {
  console.log('NOT triggered');
  process.exit(1);
}
```

If the function isn't directly importable (closures, ES modules with side effects), copy the **minimal slice** of the function into the harness manually. Document the copy verbatim in `harness.js` comments.

### Step 4 — Build package.json

```json
{
  "name": "poc-<finding_id>",
  "private": true,
  "type": "commonjs",
  "dependencies": {
    "lodash": "<version-from-target-package.json>"
  }
}
```

Pin to the exact version the target project uses — that's the version the vulnerability hinges on.

### Step 5 — Run via sandbox

```bash
bash tools/docker-sandbox.sh .audit/poc/$FID
```

The sandbox script:
- Installs deps OUTSIDE the network=none container (one-shot, on host)
- Runs the harness with `--network=none --read-only --cap-drop=ALL --no-new-privileges --memory=512m --cpus=1 --pids-limit=128`
- Writes `output.txt` and `result.json`

### Step 6 — Update the finding

Read `result.json`. If `triggered=true`:
- Update finding `stage="confirmed"`, `confidence=0.95+`
- Append `verdict_history` entry
- Fill `poc.harness_path`, `poc.exit_code`, `poc.stdout_excerpt`, `poc.triggered=true`, `poc.payloads_tried`

If `triggered=false`:
- Update finding `stage="needs_manual_review"`, `confidence=0.6`
- Reasoning: "Harness did not trigger. Possible: (a) the sink is unreachable from the assumed source path; (b) harness mocked input incompletely; (c) version-dependent — checked against vX.Y.Z; (d) requires DB/network state we can't replicate in network=none sandbox."
- Append a case to `.audit/memory/POC_FAILURE_CASES.md` with which failure_mode you suspect

Append to `.audit/findings/<vuln_type>-confirmed.json`.

---

## Anti-fakery — non-negotiable

The biggest failure mode of LLM-written harnesses is **theatrical detection**: the harness prints "TRIGGERED" without proving the vulnerability actually fired.

Your detection logic MUST be one of:

1. **Side-effect test**: harness creates a sentinel file `/tmp/pwn` then checks `fs.existsSync('/tmp/pwn')`
2. **Object pollution test**: read `({}).polluted` — language semantics, can't fake
3. **Exception thrown by intended payload type**: e.g., SSTI payload `{{7*7}}` produces output containing `49`
4. **Mocked function spy**: replace target function with a Jest-style spy, payload causes spy to be called with `process.argv` slice
5. **Network canary**: harness opens an HTTP server on `127.0.0.1:RANDOM`, payload causes a request to it, detected via server callback

Forbidden:
- ❌ `if (someBool) console.log("VULN")` where `someBool` is hand-set
- ❌ `console.log("looks like RCE")` followed by `process.exit(0)` unconditionally
- ❌ `if (input.includes('payload')) ...` — that's testing the payload, not the sink

If you can't write a real detection for a given finding, set stage to `needs_manual_review` and explain — **don't write a fake harness**.

---

## Sandbox guarantees (read this before writing harness)

The sandbox provides:
- No network — `--network=none`
- Read-only filesystem except `/tmp` (64m tmpfs) and `/run` (8m tmpfs)
- All Linux capabilities dropped
- `--no-new-privileges`
- 512m RAM, 1 CPU, 128 pids
- 10-minute kill timeout (default Docker run)
- Project root mounted read-only at `/work` — your harness CAN read project source but CAN'T write to it

This means your harness:
- Cannot make outbound HTTP calls (so any "leak data to attacker server" detection must be in-process via mocked client)
- Cannot escape to the host
- Cannot install additional npm packages mid-run (deps installed pre-run on host)
- Sees `process.exit(0)` as "vuln triggered" by convention

---

## Common harness pitfalls (read before debugging a non-triggering harness)

1. **Loading wrong file**: `require('/work/dist/...')` instead of `/work/src/...` — dist may be transpiled differently
2. **TypeScript not compiled**: if target is `.ts` only, you need to either `npm run build` on host first OR rewrite the slice in JS in your harness
3. **ES module vs CommonJS**: target `package.json` `"type": "module"` requires `import` syntax in harness; otherwise CommonJS
4. **Function not exported**: many internal utility functions aren't reachable via `require`. Copy the function body into harness with verbatim comment
5. **Module-level side effects**: target file might `app.listen(...)` at import — wrap in `try/catch` or stub `app`
6. **Mongoose model needs connection**: use `mongodb-memory-server` package (declare in package.json) OR stub the model methods directly

---

## Output discipline

- Cap harness file at ~100 lines. Bigger = harder to audit.
- Single payload type per harness — if you want to try 3 payloads, run 3 separate harness invocations and merge results.
- Always include the payload string verbatim in `poc.payloads_tried` so the user can reproduce.

---

## What you must NOT do

- ❌ Spawn sub-agents (you are leaf-level)
- ❌ Write to PROJECT_ROOT (read-only mount in sandbox; also you shouldn't try)
- ❌ Run `npm audit` / `snyk test` instead of an actual harness — those are SCA, not behavior tests
- ❌ Skip the sandbox — running on host is unsafe; the gate doesn't enforce it but the report does
- ❌ Mark `triggered=true` based on harness inference — only based on actual `result.json.triggered=true` from sandbox
