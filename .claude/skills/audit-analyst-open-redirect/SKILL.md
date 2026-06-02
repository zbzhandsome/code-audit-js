---
name: audit-analyst-open-redirect
description: Phase 3 Analyst for Open Redirect in JS/Node.js. Investigates sink-targets.json["buckets"]["open_redirect"] — covers res.redirect, ctx.redirect with user-controlled URLs. Outputs findings/open_redirect-raw.json.
---

# audit-analyst-open-redirect — Phase 3 Analyst

## Inputs

```bash
jq '.buckets["open_redirect"]' .audit/sink-targets.json
```

## Output — `.audit/findings/open_redirect-raw.json`

Required:
- `vulnerability_type` = `"open_redirect"`
- `cwe_ids` = `["CWE-601"]`
- `owasp_ids` = `["A01:2021"]`

## Per-pattern playbook

### `res.redirect(req.query.next)`

```js
res.redirect(req.query.next);              // P1 — direct
res.redirect(302, req.body.url);           // P1
res.redirect('/login?next=' + req.query.next);  // safe path (only path control), but the inner `next` may be re-redirected later — note for cross-finding chain
ctx.redirect(req.query.url);                // Koa equivalent
```

### Common bypass tricks attackers use against weak defenses

If you see a defense, check it carefully — these all bypass naive checks:
- `//evil.com` — protocol-relative
- `\\\\evil.com` — backslash on Windows
- `https://attacker.com\\@example.com/` — uses url userinfo as confusing prefix
- `/\\evil.com` — leading slash + backslash
- `https://example.com.evil.com` — substring check fooled by suffix
- `https://example.com@evil.com` — userinfo bypass

A real defense:
```js
function safeRedirect(url) {
  try {
    const u = new URL(url, 'http://x');     // base ensures relative URLs don't crash
    if (!u.protocol.startsWith('http')) return '/';
    if (!ALLOWED_HOSTS.has(u.host)) return '/';
    return u.toString();
  } catch { return '/'; }
}
```

A weak defense (vulnerable):
```js
if (url.startsWith('http://example.com/') || url.startsWith('/')) {
  res.redirect(url);  // ✗ — `/\\evil.com` bypasses, `https://example.com.evil.com/` bypasses
}
```

## Source tracing

Standard: `req.query.next` / `req.body.url` / `req.params.target`. Also OAuth `state` round-trips.

## Severity

Open redirect alone is medium. But it routinely chains:
- **Phishing** — looks like trusted domain redirects to attacker's lookalike
- **OAuth flow takeover** — when redirect param controls callback URL → attacker captures auth code → high
- **CRLF injection in URL** → header injection if `redirect()` doesn't sanitize newlines (very rare in modern Express)

| Reach | Use case | Severity |
|---|---|---|
| Public unauth | OAuth callback param | **high** |
| Public unauth | post-login `next` param | **medium** |
| Authed | profile / link share | **low** |

## Suggestion

```js
// BAD
res.redirect(req.query.next);

// GOOD A — only allow path
const next = String(req.query.next || '/');
if (!next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\')) {
  return res.redirect('/');
}
res.redirect(next);

// GOOD B — host whitelist
const ALLOWED = new Set(['example.com', 'app.example.com']);
const u = new URL(String(req.query.next || ''), 'http://_');
if (!ALLOWED.has(u.host)) return res.redirect('/');
res.redirect(u.toString());
```

## Anti-hallucination

- Don't claim `res.redirect('/path/' + x)` is safe — `x` could be `../evil.com`
- Don't drop a finding because there's a "startsWith /" check — those are bypassable
- Run defense check case sensitively — Windows Express may behave differently for `\\`

## What NOT to do

- ❌ Run a PoC; Phase 5
- ❌ Report `res.redirect('/static-path')` (no user input)
