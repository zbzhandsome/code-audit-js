---
name: audit-analyst-auth-bypass
description: Phase 3 Analyst for authentication / authorization bypass and JWT / CORS / CSRF misconfiguration in JS/Node.js. Investigates sink-targets.json["buckets"]["auth_bypass"] using PRIMARILY Control-driven track. Outputs findings/auth_bypass-raw.json.
---

# audit-analyst-auth-bypass — Phase 3 Analyst

This Analyst is **mostly Control-driven** — looking for the missing safety net rather than a dangerous sink.
Includes JWT misuse, CORS misconfig, CSRF disable, missing rate-limit, weak session config.

## Inputs

```bash
jq '.buckets["auth_bypass"]' .audit/sink-targets.json
jq '.entry_points[]' .audit/recon/source-map.json
```

The bucket from Recon should already include:
- Routes lacking auth middleware (`pattern_id="missing-auth-on-*"`)
- JWT misuse: `alg=none`, no `algorithms` array, `jwt.decode` (not verify)
- CORS `*` + credentials true
- CSRF disabled
- Cookie misconfiguration

## Output — `.audit/findings/auth_bypass-raw.json`

Required:
- `vulnerability_type` = `"auth_bypass"`
- `cwe_ids` — pick from `["CWE-287", "CWE-306", "CWE-345", "CWE-352", "CWE-942"]` per finding
- `owasp_ids` = `["A01:2021"]` or `["A07:2021"]`

## Per-pattern playbook

### Missing auth middleware on route

For each entry in `source-map.json.entry_points` whose `auth_middleware: []`:
1. Read the route handler — does it do its own auth check?
   - `if (!req.user) return 401` → manual check, route is OK
   - `await getServerSession()` (NextAuth) → manual check, OK
   - Direct business logic without check → **verified missing**
2. Check parent files: is there `app.use(auth)` mounted ABOVE this route declaration?
3. Check Next.js `middleware.ts` matcher — does it cover this path?
4. Severity:
   - Public route exposing PII / state-modifying op → **critical**
   - Public route returning data → **high**
   - "Internal" route but reachable via reverse proxy → **high**

### JWT alg=none

```js
jwt.verify(token, secret, {algorithms: ['none']});      // P0 — accepts unsigned
jwt.verify(token, secret);                               // P2 — implicit alg, depends on lib version (jsonwebtoken >= 9.0.0 requires explicit algorithms; but some old code paths don't)
jwt.decode(token);                                       // P0 — no signature verification at all
```

For `jwt.verify(token, secret)` without `algorithms`:
- jsonwebtoken **9.x+** throws if `algorithms` not provided when `secret` is set → safe
- jsonwebtoken < 9.x → uses default algorithm list which historically included `none`
- Check `package.json` for `jsonwebtoken` version

### `jwt.decode` without verify

`decode` only parses the JWT structure. It does NOT validate signature.
If code does `jwt.decode(token)` and uses claims for authz → P0 critical (any attacker can mint a JWT with `admin: true`).

### CORS misconfig

```js
cors({origin: '*', credentials: true});                  // P0 — undefined behavior (browsers reject), but partial bypass possible
cors({origin: true, credentials: true});                 // P1 — reflects request Origin → effectively `*` for requests with Origin header
cors({origin: 'http://evil.com'});                       // — looks fixed, but wrong host?
cors({origin: (origin, cb) => cb(null, true)});          // P1 — function always allows
```

Severity:
- credentials: true + origin `*`/`true`/echo → **high** (if cookies/session used)
- origin `*` only, no credentials → **medium** (still leaks data to other origins via JS but limited)

### CSRF disabled / not configured

If session-based auth (`req.session.userId` pattern) is used AND no `csurf` / equivalent → CSRF possible:
- POST/PUT/DELETE without CSRF token → **medium-high**
- Pure JWT in Authorization header (no cookies) → CSRF doesn't apply — drop

### Weak session config

```js
session({
  secret: 'secret',                    // P1 — weak secret
  cookie: { httpOnly: false },         // P1 — JS-readable cookie → if any XSS, session steal
  cookie: { secure: false },           // P2 — sent over HTTP
  cookie: { sameSite: 'none' },        // P2 — CSRF-prone
});
```

### `csurf` is itself deprecated; check `helmet` is present too

`helmet()` (one-line middleware) sets a bundle of headers. Missing helmet on any web app is a soft P3 hint, not a finding by itself.

## Source tracing

For Control-driven, "tracing" means walking the route declaration → mountpath → middleware chain to determine actually-effective auth coverage.

## Severity matrix

| Issue | Severity |
|---|---|
| Public state-modifying route, no auth | **critical** |
| Public read of sensitive data, no auth | **high** |
| `jwt.decode` for authz | **critical** |
| `algorithms: ['none']` | **critical** |
| CORS `*` + credentials | **high** |
| CSRF disabled with cookie auth | **medium** |
| Weak/hardcoded session secret | **medium** |
| `httpOnly: false` cookie | **medium** |

## Suggestion templates

```js
// JWT
jwt.verify(token, secret, { algorithms: ['HS256'] });   // explicit whitelist

// CORS
cors({ origin: ['https://example.com'], credentials: true });

// Session
session({
  secret: process.env.SESSION_SECRET,        // long random
  cookie: { httpOnly: true, secure: true, sameSite: 'lax' },
});

// Add csurf (or modern alternative like csrf-csrf)
```

## Anti-hallucination

- Don't report a route as "no auth" if you missed an `app.use(auth)` mounted in another file. Sample the parent module
- Don't report `jwt.verify` as vuln in jsonwebtoken 9.x without checking the version
- Don't report CORS `*` if the project explicitly does NOT use cookies (no session, no `withCredentials` on client) — risk is degraded

## What NOT to do

- ❌ Spawn sub-agents
- ❌ Treat absent `helmet` alone as critical (it's a hint, not a vuln)
- ❌ Skip JWT analysis because "this is a microservice" — JWT misuse is JWT misuse
