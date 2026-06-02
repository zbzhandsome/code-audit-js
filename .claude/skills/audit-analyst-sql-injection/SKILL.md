---
name: audit-analyst-sql-injection
description: Phase 3 Analyst for SQL injection in JS/Node.js. Investigates sink-targets.json["buckets"]["sql_injection"] using dual-track audit. Outputs findings/sql_injection-raw.json. Focus: raw mysql/pg, knex.raw, sequelize.query/literal, prisma.$queryRawUnsafe, TypeORM raw query.
---

# audit-analyst-sql-injection — Phase 3 Analyst (JS variant)

## Inputs

```bash
jq '.buckets["sql_injection"]' .audit/sink-targets.json
jq '.entry_points[]' .audit/recon/source-map.json
```

Read FALSE_POSITIVE_CASES.md for `#sqli` `#sequelize` `#prisma` `#knex` tags.

## Output — `.audit/findings/sql_injection-raw.json`

Required:
- `vulnerability_type` = `"sql_injection"`
- `cwe_ids` = `["CWE-89"]`
- `owasp_ids` = `["A03:2021"]`

## Sink-driven Track

### Per `pattern_id` playbook

| `pattern_id` | What to investigate |
|---|---|
| `prisma.queryRawUnsafe` | Always real if user input flows in. P0. |
| `knex.raw` | Read for `?` placeholders or template-literal raw. `knex.raw('... ?', [v])` safe. `knex.raw(\`... ${v}\`)` vuln. |
| `sequelize.query` | Look for `replacements` or `bind` option. Without those + concat input → vuln. |
| `Sequelize.literal` | Almost always vuln if `req.*` flows in. |
| `mysql.query.concat` / `pg.query.concat` | Walk back to find string construction. `?` / `$1` placeholders defense. |
| `typeorm.query` | `query("... ?", [v])` safe. `query(\`... ${v}\`)` vuln. |
| `findOne({ where: req.body })` | TypeORM/Prisma — user controls `where` keys; can leak more rows but not exec arbitrary SQL. P1, not P0. |

### Step-by-step

1. Read file ±15 lines around match
2. Determine: parameterized or concatenated?
3. If concatenated → trace input source via `rg`:
   ```bash
   rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' '<callerFnName>\(' "$PROJECT_ROOT"
   ```
4. Walk back to entry point (route handler / queue consumer / cron)
5. Severity matrix:

| Reach | Operation | Severity |
|---|---|---|
| Public unauth | UPDATE/DELETE/INSERT | **critical** |
| Public unauth | SELECT only | **high** |
| Authed user | any | **high** (full DB compromise) |
| Authed admin | any | **medium** |
| Internal cron / RPC | any | **medium** |
| Not reachable | — | drop |

## Control-driven Track — usually no-op

Rare. Two cases:
- Custom WAF/sanitizer that filters single quotes but ORM uses different escape → bypass possible. Add as `track=control_driven`.
- Path checks before route reaches sink — if check is bypassable, separate `auth_bypass` finding.

## Suggestion templates

```js
// BAD
db.query(`SELECT * FROM users WHERE name = '${name}'`);

// GOOD A — parameterized
db.query('SELECT * FROM users WHERE name = ?', [name]);

// GOOD B — Knex
knex('users').where({name});                    // best
knex.raw('SELECT * FROM users WHERE name = ?', [name]);  // OK

// GOOD C — Prisma
prisma.user.findMany({ where: { name } });
prisma.$queryRaw\`SELECT * FROM "User" WHERE name = ${name}\`;  // tagged template, safe
```

## Anti-hallucination

- Every snippet from real Read
- Don't claim Prisma's `$queryRaw` is unsafe (it's tagged-template parameterized)
- Don't claim `mysql.escape(...)` is enough on its own without testing for IN-clause / ORDER-BY contexts

## What NOT to do

- ❌ Run query PoC — Phase 5
- ❌ Skip a finding because "ORM probably handles it"
- ❌ Report findings in `*.test.*` / fixtures unless they bleed to prod
