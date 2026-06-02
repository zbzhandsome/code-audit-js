---
name: audit-analyst-regex-dos
description: Phase 3 Analyst for Regular Expression Denial of Service in JS/Node.js. Investigates sink-targets.json["buckets"]["regex_dos"] — covers user-input compiled as RegExp, catastrophic-backtracking patterns, vulnerable validation regex. Outputs findings/regex_dos-raw.json.
---

# audit-analyst-regex-dos — Phase 3 Analyst

## Inputs

```bash
jq '.buckets["regex_dos"]' .audit/sink-targets.json
```

## Output — `.audit/findings/regex_dos-raw.json`

Required:
- `vulnerability_type` = `"regex_dos"`
- `cwe_ids` = `["CWE-1333"]`
- `owasp_ids` = `["A05:2021"]`

## Two distinct sub-cases

### Case A — User input compiled as RegExp

```js
new RegExp(req.body.pattern);
RegExp(req.query.q, 'i');
```

P0 if reachable from public HTTP — attacker can supply pathological pattern like `(a+)+` or `^(([a-z])+.)+[A-Z]([a-z])+$`.

Severity:
- Public unauth → **high** (DoS the worker)
- Authed → **medium**

### Case B — Hardcoded regex with catastrophic backtracking, applied to user input

Look for hardcoded regex applied to `req.body.x`. Patterns at risk:

- `(a|aa)+` — alternation with overlap
- `(a+)+` — nested quantifier on optional
- `(a*)*` — same
- `^(([a-z])+.)+[A-Z]([a-z])+$` — classic
- `^(.*)*$` — matches everything but pathologically slow
- `email regex` — the famous one (`^([a-zA-Z0-9_\-\.]+)@(([a-zA-Z0-9-]+\.)+)([a-zA-Z]{2,4}|[0-9]{1,3})$`) — backtracks on long invalid input

These are P1 if applied to req.body / req.query / req.params strings.

### Detection heuristic for Case B

Look for:
- `\(.+\)[+*]` adjacent — alternation/group followed by `+` or `*`
- Nested quantifiers
- Common known-bad regexes from open-source CVEs (e.g. `safe-regex` / `ReDoS-checker` reports)

## Severity matrix

| Pattern | Reach | Severity |
|---|---|---|
| Case A `new RegExp(req.body.x)` | Public | **high** |
| Case B catastrophic regex | Public | **high** |
| Case A authed | Authed | **medium** |
| Case B regex applied to short input only | Public | **low** |

## Suggestion

```js
// BAD
const r = new RegExp(req.body.pattern);
input.match(r);

// GOOD A — drop the use case (don't compile user regex)

// GOOD B — fix algorithm (replace `(a+)+` with `a+` if intent is "match one or more a")

// GOOD C — bound input length and use timeout via worker thread
const MAX = 1024;
if (input.length > MAX) return res.status(413).end();
```

## Anti-hallucination

- Don't claim a regex is ReDoS-vulnerable without checking it has nested-quantifier or alternation-overlap structure
- Test mentally: would a string of length 50 cause exponential blowup? If you're uncertain, mark `confidence: 0.6` and `needs_manual_review` candidate
- Don't drop a finding because there's an `input.length < N` check unless N is small (< 200)

## What NOT to do

- ❌ Run actual ReDoS PoC outside Phase 5
- ❌ Report all regexes as ReDoS — only patterns with structural risk
- ❌ Confuse with regex injection (different category — when user input is part of regex semantics)
