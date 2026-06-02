---
name: audit-analyst-nosql-injection
description: Phase 3 Analyst for NoSQL injection (primarily MongoDB / Mongoose) in JS/Node.js. Investigates sink-targets.json["buckets"]["nosql_injection"]. Outputs findings/nosql_injection-raw.json. Focus: Model.find(req.body), $where eval, $ne / $gt operator injection, mongo runCommand.
---

# audit-analyst-nosql-injection — Phase 3 Analyst

## Inputs

```bash
jq '.buckets["nosql_injection"]' .audit/sink-targets.json
jq '.entry_points[]' .audit/recon/source-map.json
```

Check `package.json` for mongoose / mongodb version. Read FALSE_POSITIVE_CASES.md for `#nosqli` `#mongoose` tags.

## Output — `.audit/findings/nosql_injection-raw.json`

Required:
- `vulnerability_type` = `"nosql_injection"`
- `cwe_ids` = `["CWE-943"]`
- `owasp_ids` = `["A03:2021"]`

## Per-pattern playbook

### `Model.find(req.body)` / `findOne(req.body)`

The classic. Attacker sends `{password: {$ne: ""}}` to bypass password check.

1. Read file ±20 lines
2. Look for sanitization:
   - `express-mongo-sanitize` middleware in app file → defense
   - `mongo-sanitize` per-call → defense
   - `String(req.body.x)` strict cast → partial defense
   - schema with explicit `type: String` and Mongoose strict mode → some defense (unknown operators get rejected at validation, but the find call itself runs first)
3. Severity:
   - Login flow (`User.findOne({user, password})` → bypass with `$ne`) → **critical**
   - Public list/search → **high** (data exfiltration)
   - Authed user search → **medium** (lateral data view)

### `$where` JS eval

```js
db.collection.find({ $where: req.body.cond });
```

`$where` runs JS in MongoDB. If `cond` is user-controlled string → P0 (RCE within MongoDB process, can read all data + sometimes shell).

### `runCommand({eval: ...})` / `db.eval`

Deprecated since MongoDB 4.2 but still seen in legacy code. P0.

### `aggregate([{$match: req.body}])`

Same risk as `find(req.body)` but in pipeline context.

### `where: req.params.id`

Generally safe IF `id` is cast to ObjectId. If not, `{id: {$gt: ""}}` returns first match.

```js
User.findById(req.params.id);          // mongoose auto-casts to ObjectId — defense
User.findOne({_id: req.params.id});    // mongoose still casts — defense
User.findOne({_id: req.body._id});     // ✗ mongoose doesn't cast nested → vuln
```

## Source tracing

Trace `req.body.x` → router → controller → service → mongoose call.

If body is validated via Joi/Zod with strict types **before** the mongoose call → likely safe (FP candidate).

## Severity matrix

| Sink | Reach | Severity |
|---|---|---|
| Login findOne with body password | Public | **critical** |
| `$where` with user input | Public | **critical** |
| Find with body filters | Authed user | **high** |
| Find with cast id | Authed | **drop** (safe) |

## Suggestion

```js
// BAD
User.findOne({email: req.body.email, password: req.body.password});

// GOOD A — strict cast
User.findOne({email: String(req.body.email), password: String(req.body.password)});

// GOOD B — sanitize middleware
app.use(require('express-mongo-sanitize')());

// GOOD C — schema validate first
const {value, error} = LoginSchema.validate(req.body);
if (error) return res.status(400).end();
User.findOne(value);
```

## Anti-hallucination

- Don't claim `findById` is vulnerable (it auto-casts)
- Don't claim `findOne({_id: ObjectId(req.params.id)})` is vulnerable
- Verify in code that the `req.body` actually flows in — sometimes it's a wrapped DTO that's safe

## What NOT to do

- ❌ Run a Mongo PoC — Phase 5
- ❌ Report mongoose schema files (they're not query sites)
- ❌ Confuse SQL injection grammar with NoSQL operator injection
