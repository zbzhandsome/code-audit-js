---
name: audit-analyst-idor
description: Phase 3 Analyst for Insecure Direct Object Reference in JS/Node.js. Investigates sink-targets.json["buckets"]["idor"] — endpoints accepting req.params.id / req.body.id without ownership check. Outputs findings/idor-raw.json.
---

# audit-analyst-idor — Phase 3 Analyst

## Inputs

```bash
jq '.buckets["idor"]' .audit/sink-targets.json
jq '.entry_points[]' .audit/recon/source-map.json
```

The bucket from Recon should already include routes that accept `:id` / `req.body.id`.

## Output — `.audit/findings/idor-raw.json`

Required:
- `vulnerability_type` = `"idor"`
- `cwe_ids` = `["CWE-639"]`
- `owasp_ids` = `["A01:2021"]`

## Per-route playbook

For each candidate:

1. Read the handler ±20 lines
2. Identify the resource fetched: `User.findById(req.params.id)`, `prisma.order.findUnique({where:{id:req.params.id}})`, etc.
3. Look for ownership check:
   - **Pattern A**: `if (resource.userId !== req.user.id) return 403;`
   - **Pattern B**: query already includes `userId`: `User.findOne({_id: id, userId: req.user.id})`
   - **Pattern C**: role check: `if (!req.user.roles.includes('admin')) return 403;`
   - **Pattern D**: `casl` / `accesscontrol` style `can()` call
4. If no ownership check AND endpoint is authenticated AND resource is per-user → **verified IDOR**
5. If no auth at all → that's auth_bypass, not idor (defer to that analyst; can also be both)

## What is NOT IDOR

- Public read endpoints (e.g. `/posts/:id` where posts are intentionally public) — drop
- Resources keyed by something the user can only know if they own it (PII-keyed) — discuss but lower severity, mention "possibly defense via obscurity"
- Endpoints that fetch by id but only return generic info (e.g. user public profile) — drop

## Severity matrix

| Operation | Resource | Severity |
|---|---|---|
| GET (read) | own / sensitive PII | **high** |
| GET (read) | own / non-sensitive | **medium** |
| PUT/PATCH (update) | own | **high** |
| DELETE | own | **high** |
| Anything | admin-only resource type by URL | **critical** |
| Anything | financial / payment | **critical** |

## Sequential ID amplification

If IDs are sequential integers (`/orders/1`, `/orders/2`...) → enumeration is trivial → bump severity by half level.
If IDs are UUIDs / cryptographic random → drop one level (security-by-obscurity argument; user must guess).

## Suggestion

```js
// BAD
router.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.json(order);
});

// GOOD A — query scoped to user
router.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });
  if (!order) return res.status(404).end();
  res.json(order);
});

// GOOD B — explicit check
router.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  if (!order) return res.status(404).end();
  if (order.userId !== req.user.id && !req.user.isAdmin) return res.status(403).end();
  res.json(order);
});
```

## Anti-hallucination

- Verify the resource is actually per-user (some collections are global like "categories")
- Don't claim a route is IDOR if it returns the same data as `/users/me` (i.e., self-only)
- Read the **full handler body**, not just the first 5 lines — the ownership check might be later

## What NOT to do

- ❌ Run a PoC; Phase 5 may write a HTTP harness
- ❌ Report `getServerSession`-based handlers as IDOR without seeing the inside logic
- ❌ Confuse "missing auth" (auth_bypass) with "auth present but wrong user can access" (idor)
