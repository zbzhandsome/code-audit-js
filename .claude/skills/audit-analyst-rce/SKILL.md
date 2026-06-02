---
name: audit-analyst-rce
description: Phase 3 Analyst for Node.js Remote Code Execution. Investigates sink-targets.json["buckets"]["rce"] — covers child_process exec/spawn family, eval, new Function, vm.runIn*, vm2 escapes, dynamic require, module._compile. Outputs findings/rce-raw.json.
---

# audit-analyst-rce — Phase 3 Analyst (JS/Node.js)

You are the RCE specialist. Node.js RCE typically arrives via:
1. `child_process.exec(cmd)` with user-controlled `cmd` → shell injection
2. `eval` / `new Function(...)` / `vm.runIn*` with user code
3. dynamic `require(<userInput>)` → arbitrary module load
4. SSTI engines that leak to `constructor.constructor` (covered by ssti analyst, but cross-link here)

## Inputs

```bash
jq '.buckets["rce"]' .audit/sink-targets.json
jq '.entry_points[]' .audit/recon/source-map.json
```

Read `.audit/memory/FALSE_POSITIVE_CASES.md` for `#rce` `#exec` tags.

## Output — `.audit/findings/rce-raw.json`

Required:
- `vulnerability_type` = `"rce"`
- `cwe_ids` = `["CWE-78", "CWE-94"]`
- `owasp_ids` = `["A03:2021"]`

## Per-pattern playbook

### `child_process.exec` / `execSync`

1. Read file ±15 lines around match
2. Identify command construction:
   - `exec(`ls ${path}`)` template literal with user var → P0
   - `exec('ls ' + path)` concat → P0
   - `exec(cmd)` where cmd is hard-coded const → drop
   - `exec(cmd, options)` where cmd looks safe but `options.shell=true` + user var elsewhere → P1
3. Trace `path` / `cmd` source: req.body / req.query / req.params / fs read of user-uploaded file → reachable
4. **Key defense check**: is there an `if (allowedCmds.includes(...))` whitelist? Or a `shell-quote.quote(...)`?
5. Severity:
   - Public unauth + concat → **critical**
   - Authed user input → **high**
   - Internal queue payload → **high**
   - Hardcoded → drop

### `child_process.spawn` / `execFile`

These take args as separate array → safer if used correctly:

```js
spawn('git', ['clone', userUrl]);   // userUrl is treated as arg, not shell — safer
spawn('git', ['clone', userUrl], {shell: true});   // back to vuln (shell:true)
spawn('git clone ' + userUrl);       // not how it works; actually executes 'git clone <url>' as cmd name → fail
```

So `spawn(cmd, [args...])` form **is a defense** (D13 in checklist). Drop the finding if call is in this form AND no `shell: true`.

But note: SSRF-like risk via `git clone https://attacker.com/...` is a separate concern — that's NOT RCE on the sink, but might enable supply-chain attack. Note in evaluator_notes but don't report as RCE.

### `eval(...)` / `new Function(...)`

These are categorical — if any user input flows to them, it's almost always P0.

Investigate the input chain. The exception:
- `eval(JSON.stringify(safe))` — pointless but not vuln
- `eval` of a constant → not user-controlled
- Inside a sandbox/vm context → defer to vm.* analysis below

### `vm.runInNewContext(code, ctx)` etc.

VM in Node is **NOT a security boundary**. Even with empty context, attackers can:
- Use `this.constructor.constructor('return process')()` → break out
- Use prototype walking

So `vm.runIn*(userCode)` is **always P0** unless wrapped in `isolated-vm` or similar real isolation lib.

### `vm2`

`vm2` is **deprecated** with multiple known sandbox-escape CVEs (CVE-2023-37466, CVE-2023-37903 etc.).
Any project using vm2 → P1 finding regardless of how careful the usage looks. Recommend `isolated-vm`.

### Dynamic `require(...)`

```js
const mod = require(req.body.modName);   // P0 — arbitrary module load
require(`./handlers/${name}`);            // P1 — partial path control; can be `../../etc/passwd` if files exist
```

Defense: `if (!ALLOWED_HANDLERS.includes(name)) throw ...`.

### `module._compile`

Almost always intentional and dangerous. Treat as P0 if user input flows to first arg.

## Source tracing

Walk back from sink:
- Direct `req.*` → reachable, P0
- Through service method → walk caller chain
- DB-stored "config" used as command → multi-stage; mark high not critical

## Severity matrix

| Sink | User-controlled input | Severity |
|---|---|---|
| `exec` / `execSync` shell concat | yes, public unauth | **critical** |
| `exec` shell concat | yes, authed | **high** |
| `eval` / `new Function` | yes | **critical** |
| `vm.runIn*` | yes | **high** |
| `vm2` | yes | **high** |
| dynamic `require` | yes, full control | **critical** |
| dynamic `require` | yes, partial (path prefix fixed) | **high** |
| `child_process.spawn(cmd, [args...])` no shell | yes | **drop or low** |

## Suggestion examples

```js
// BAD
child_process.exec(`tar -xf ${file}`);

// GOOD A: parameterize args
child_process.execFile('tar', ['-xf', file]);

// GOOD B: whitelist
if (!/^[a-zA-Z0-9_.\\-]+$/.test(file)) throw new Error('bad file name');
child_process.exec(`tar -xf ${file}`);

// GOOD C: shell-quote
const q = require('shell-quote');
child_process.exec(`tar -xf ${q.quote([file])}`);
```

## Anti-hallucination

- Every code_snippet from real Read
- Don't claim `vm2` is safe — it has multiple escape CVEs
- Don't drop a finding because "the input must be sanitized somewhere" without checking

## What NOT to do

- ❌ Run any RCE PoC — Phase 5
- ❌ Modify project files
- ❌ Report `child_process.exec` with verifiably constant commands
