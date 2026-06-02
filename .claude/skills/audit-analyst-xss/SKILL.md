---
name: audit-analyst-xss
description: Phase 3 Analyst for XSS in JS/Node.js (server-side template + reflected + DOM in SSR'd code). Investigates sink-targets.json["buckets"]["xss"]. Outputs findings/xss-raw.json. Focus: res.send/render unsafe, dangerouslySetInnerHTML, innerHTML, v-html, raw template output.
---

# audit-analyst-xss — Phase 3 Analyst

## Inputs

```bash
jq '.buckets["xss"]' .audit/sink-targets.json
jq '.entry_points[]' .audit/recon/source-map.json
```

## Output — `.audit/findings/xss-raw.json`

Required:
- `vulnerability_type` = `"xss"`
- `cwe_ids` = `["CWE-79"]`
- `owasp_ids` = `["A03:2021"]`

## Per-pattern playbook

### `res.send(req.body.x)` / `res.write(...)` / `res.end(...)`

If response Content-Type is HTML (default for `res.send` of a string), and string is user-controlled and not escaped → **reflected XSS**.

If `res.json(...)` → not XSS by itself (Content-Type is `application/json`), but if attacker controls Content-Type override or it's later embedded in HTML → still risky. Note in evaluator_notes.

### Template engines — raw output markers

| Engine | Safe | Unsafe (raw) |
|---|---|---|
| EJS | `<%= x %>` | `<%- x %>` |
| Handlebars | `{{x}}` | `{{{x}}}` or `noEscape: true` |
| Pug | `#{x}` | `!{x}` |
| Mustache | `{{x}}` | `{{{x}}}` |
| Nunjucks | `{{x}}` (autoescape on) | `{{x|safe}}` or autoescape off |

If `<%-` / `{{{` / `!{` flows user data → **stored or reflected XSS**.

### React `dangerouslySetInnerHTML`

```jsx
<div dangerouslySetInnerHTML={{__html: userText}} />
```

- If `userText` is sanitized via DOMPurify before passing in → defense (D11)
- If raw → P1 stored XSS

### Vue `v-html`

```html
<div v-html="userText"></div>
```

Same — needs DOMPurify or equivalent.

### `innerHTML` / `outerHTML` / `document.write`

Only relevant in code that runs in the browser. JS files in `src/client` / `pages` / `components` count; `src/server` doesn't.

### Cookie / Header reflection (rare)

```js
res.setHeader('X-Custom', req.headers['x-foo']);
```

Header reflection is mostly XS-Search / cache poisoning, not XSS. Skip unless it's `Content-Type: text/html` body.

## Source tracing

Trace `req.*` → controller → `res.send` / `res.render({var: x})` / template inclusion.

Watch for **multi-stage reflected**: data stored in DB → another endpoint reads + sends → if not escaped at output, stored XSS.

## Severity matrix

| Reach | Storage | Severity |
|---|---|---|
| Reflected (single request) | none | **medium** |
| Reflected with auth tokens stealable (cookies httpOnly false?) | — | **high** |
| Stored (DB → other users render) | — | **high** |
| Admin-only stored | — | **medium** |
| Self-XSS only (only attacker sees their own injection) | — | **low** / drop |

If `httpOnly: false` is in the cookie config AND there's any reflected/stored XSS → **bump severity** by one level.

## Suggestion

```js
// BAD
app.get('/echo', (req, res) => res.send(`<p>${req.query.msg}</p>`));

// GOOD A — proper template engine
res.render('echo', { msg: req.query.msg });        // template auto-escapes

// GOOD B — escape manually
const escapeHtml = require('escape-html');
res.send(`<p>${escapeHtml(req.query.msg)}</p>`);

// GOOD C — sanitize for "rich text" use cases
const DOMPurify = require('isomorphic-dompurify');
res.send(`<p>${DOMPurify.sanitize(req.query.msg)}</p>`);
```

## Anti-hallucination

- Don't claim React JSX `{x}` is XSS — it auto-escapes
- Don't claim `res.json(req.body)` is XSS — JSON content-type
- Don't claim `<%- x %>` is safe — that's the unsafe variant in EJS

## What NOT to do

- ❌ Run XSS PoC in browser; Phase 5 statically detects "raw output" via harness
- ❌ Confuse SSTI (template body controlled) with XSS (data injected)
- ❌ Report XSS in CSP-protected contexts without checking the CSP header
