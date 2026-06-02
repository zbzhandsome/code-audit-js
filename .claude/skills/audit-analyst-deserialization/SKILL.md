---
name: audit-analyst-deserialization
description: Phase 3 Analyst for unsafe deserialization in JS/Node.js. Investigates sink-targets.json["buckets"]["unsafe_deserialize"] — covers node-serialize.unserialize (CVE-2017-5941), funcster, serialize-javascript reverse-eval, marshal. Outputs findings/unsafe_deserialize-raw.json.
---

# audit-analyst-deserialization — Phase 3 Analyst (JS variant)

JS deserialization differs from Java's gadget-chain world. The main RCE vector is `node-serialize` style libs that **embed and re-eval JS code** via the magic prefix `_$$ND_FUNC$$_`. There is no equivalent of CC1/Spring1 — the lib itself is the gadget.

## Inputs

```bash
jq '.buckets["unsafe_deserialize"]' .audit/sink-targets.json
jq '.entry_points[]' .audit/recon/source-map.json
```

Check `package.json` for `node-serialize` / `funcster` / `serialize-javascript` / `marshal`.

## Output — `.audit/findings/unsafe_deserialize-raw.json`

Required:
- `vulnerability_type` = `"unsafe_deserialize"`
- `cwe_ids` = `["CWE-502"]`
- `owasp_ids` = `["A08:2021"]`

## Per-lib playbook

### `node-serialize.unserialize` (CVE-2017-5941)

Any call where input flows from `req.*` / queue / DB-stored serialized blobs → **P0 critical**. The lib invokes embedded function literals on deserialize. There is no safe configuration.

Recommend replacing with `JSON.parse` (loses function support, but functions in serialized data is usually a misuse).

### `funcster.deepDeserialize` / `funcster.deserialize`

Same fundamental issue as node-serialize. **P0 critical** if reachable.

### `serialize-javascript`

The library is for **server-side serialization** of objects (including functions) for embedding in HTML.
The danger is when consumers `eval()` or `Function()` the output — that's reverse-eval RCE on the consumer side.

If recon flagged `require('serialize-javascript')`, walk forward:
- Where does the output go? `res.send(serialize(x))` to a script tag? OK if user-controlled portion is properly handled.
- Is the output later `eval`'d? P0.

### `marshal.load`

Old, rarely seen. Same family as node-serialize. P0.

## Source tracing

For each candidate:
1. Read file ±15 lines
2. Find the call site argument
3. Trace input back:
   - `req.body` raw → P0 critical
   - DB-stored serialized data → P0 high (multi-stage attack)
   - File read of user upload → P0 critical
   - Hardcoded fixture → drop

## Severity matrix

| Sink | Input | Severity |
|---|---|---|
| `node-serialize.unserialize(reqBody)` | Public unauth | **critical** |
| `node-serialize.unserialize(dbVal)` | DB write reachable | **high** |
| `funcster.deserialize(payload)` | Public | **critical** |
| `serialize-javascript` output → consumer `eval` | downstream user-script | **critical** |
| Test fixture only | — | drop |

## Suggestion

```js
// BAD
const data = require('node-serialize').unserialize(req.body.payload);

// GOOD: drop the lib, use JSON
const data = JSON.parse(req.body.payload);
// (and validate data shape with Joi/Zod)
```

## Anti-hallucination

- Don't confuse `JSON.parse` with `node-serialize` — JSON.parse is safe per se
- Verify the lib is actually `node-serialize` (the npm package), not some local helper named `serialize`
- Version doesn't matter much — these libs are vulnerable by design, not by version

## What NOT to do

- ❌ Run PoC; Phase 5 handles
- ❌ Report `JSON.parse` as deserialization (it's safe; might enable proto pollution if downstream code is wrong, but that's the prototype_pollution analyst)
- ❌ Modify project files
