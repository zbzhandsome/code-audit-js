---
name: audit-analyst-ssti
description: Phase 3 Analyst for Server-Side Template Injection in JS/Node.js. Investigates sink-targets.json["buckets"]["ssti"] — covers EJS, Handlebars (noEscape / triple-stash), Pug, Nunjucks, Mustache, doT, Marko. Outputs findings/ssti-raw.json. SSTI in JS often leads to RCE via constructor.constructor escape.
---

# audit-analyst-ssti — Phase 3 Analyst

JS template engines vary in safety. SSTI happens when **template content (not data)** is user-controlled.
The danger: many JS template engines compile to JS functions, allowing `{{constructor.constructor('return process')()}}` to break out and run arbitrary code.

## Inputs

```bash
jq '.buckets["ssti"]' .audit/sink-targets.json
jq '.entry_points[]' .audit/recon/source-map.json
```

## Output — `.audit/findings/ssti-raw.json`

Required:
- `vulnerability_type` = `"ssti"`
- `cwe_ids` = `["CWE-1336"]`
- `owasp_ids` = `["A03:2021"]`

## Per-engine playbook

### EJS

```js
ejs.render(template, data);              // template fixed, data dynamic — safe
ejs.render(req.body.template, data);     // template controlled — P0 RCE
ejs.compile(req.body.template);          // P0
```

EJS allows arbitrary JS via `<% %>` tags. If user controls template body → trivial RCE. P0.

### Handlebars

Slightly safer because Handlebars doesn't run arbitrary JS in expressions, BUT:
```js
Handlebars.compile(userTpl);                      // userTpl-controlled → very high risk
Handlebars.compile(tpl, {noEscape: true});        // disables HTML escape; XSS risk if data is user-controlled
{{{userInput}}}                                   // triple-stash bypasses HTML escape
```

Plus `__proto__` / `constructor` lookups in templates can be abused (CVE-2019-19919 prior to 4.4.5).

### Pug

```js
pug.compile(req.body.tpl);                        // P0 — pug compiles to JS function
pug.render(req.body.tpl);                         // P0
```

Pug supports JS expressions natively → SSTI = RCE.

### Nunjucks

Tagged-template-like syntax + filters:
```
{{ foo.constructor.constructor('return process')() }}     // classic escape
```

If `nunjucks.renderString(req.body.tpl)` → P0.

### Mustache

Logic-less by design, much harder to weaponize. But still:
```js
Mustache.render(req.body.tpl, data);
```

If template fully user-controlled, attacker can leak `data` fields → P1 (info leak), not RCE typically.

### doT / Marko

Both compile to JS like EJS. P0 if user-controlled.

## Two distinct sub-cases

### Case A — Template body user-controlled (true SSTI)

Almost always P0. Easy decision.

### Case B — Template body fixed, but inserts unescaped user data

This overlaps with XSS. Decide based on whether the template engine **runs code** when rendering user data:

- EJS `<%- userData %>` — outputs user data without escape, but doesn't run as code unless surrounded by `<% %>` markers attacker can also inject. Usually XSS-only.
- Handlebars `{{{userData}}}` — same; XSS-only.
- Nunjucks safe filter / autoescape disabled — XSS-only.

If Case B → mark as `xss` instead, route to xss analyst.

## Source tracing

Where does the template body come from?
- `fs.readFileSync('templates/' + req.body.name)` → if `name` is sanitized to a whitelist, fine; if free → SSTI by way of path traversal
- `db.fetchTemplate(req.params.id)` — admin can write template? attacker → admin privilege escalation → SSTI via stored content (multi-stage)
- `req.body.template` direct → P0 immediately

## Severity matrix

| Engine | Template control | Severity |
|---|---|---|
| EJS / Pug / Nunjucks / doT / Marko | full user control | **critical** |
| Handlebars | full user control | **high** (harder escape but possible) |
| Mustache | full user control | **medium** (data leak only) |
| Any | only data injected (Case B) | route to xss analyst |

## Suggestion

```js
// BAD
ejs.render(req.body.tpl, data);

// GOOD A — fixed template files only
ejs.renderFile(`templates/${name}.ejs`, data);  // where `name` ∈ whitelist

// GOOD B — restrict if user templates needed
// (No safe option exists for arbitrary user templates with EJS/Pug/Nunjucks.
// Move to a logic-less engine like Mustache, plus extra sandbox.)
```

## Anti-hallucination

- Verify the engine name from imports/requires, not file extension
- Don't claim Handlebars compile is RCE without showing the constructor escape works on **that version** (some engines patched specific gadgets)
- Don't conflate XSS (data injection) with SSTI (template injection)

## What NOT to do

- ❌ Run a template render PoC; Phase 5 handles
- ❌ Report data-only injection here; route to xss analyst instead
