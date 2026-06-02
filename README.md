# code-audit-js — JavaScript / Node.js 代码审计流水线

> 派生自 `~/Documents/研究/code-audit/` 的 Java 版审计系统。
> 设计思想完全相同（6 阶段 + 三角色分离 + Phase Gate + 反偷懒 + EALOC/Tier 资源纪律），
> 只把 sink 库、framework signal、tier 规则、防御 checklist 换成 JS/Node.js 生态。

---

## 与 Java 版的区别

| 维度 | Java 版 | JS/Node 版（本项目） |
|---|---|---|
| 主要框架 | Spring / Spring Boot / MyBatis / Struts2 / Jersey | Express / Koa / Fastify / NestJS / Next.js / Hapi |
| ORM | JPA / Hibernate / MyBatis | Sequelize / TypeORM / Prisma / Mongoose / Knex |
| 反序列化 | Fastjson / Jackson / XStream / Hessian / SnakeYAML | node-serialize / funcster / serialize-javascript / `JSON.parse + assign` |
| RCE 入口 | `Runtime.exec` / `ScriptEngine.eval` / SpEL/OGNL/MVEL | `child_process.exec/spawn` / `eval` / `new Function` / `vm.runIn*` / 动态 `require` |
| SSTI | Velocity / FreeMarker / Thymeleaf | EJS / Handlebars / Pug / Nunjucks / Mustache |
| 独有类型 | — | **Prototype Pollution** / **NoSQL 注入** / **Open Redirect** / **ReDoS** |
| 度量 | LOC / `pom.xml` / `build.gradle` | LOC / `package.json` / lockfile / `tsconfig` / monorepo workspaces |

---

## 6 阶段流水线（与 Java 版一致）

```
Phase 0  Metrics       (Bash, no LLM)              → .audit/metrics.json
Phase 1  Planner       audit-planner Skill         → attack-surface.md / audit-plan.md / sink-targets.json
Phase 2  Recon         audit-recon-js Skill        → recon/{tier-classification,layer1-findings,source-map}.json
Phase 3  Analysts      audit-analyst-* Skills      → findings/<vuln_type>-raw.json     (parallel, conditional)
Phase 4  Evaluator     audit-evidence-reviewer     → findings/<vuln_type>-verified.json
Phase 5  PoC           audit-poc-runner            → findings/<vuln_type>-confirmed.json + poc/<id>/
Phase 6  Report        tools/render-report.py      → audit-report.md + memory/ updates
```

阶段间唯一通信介质是 `.audit/` 下的文件（不靠 prompt narrative）。`tools/check-phase-output.sh` 通过 PostToolUse hook 自动校验工件存在、大小、JSON 合法、文件路径未幻觉。

---

## 13 个 Phase 3 Analyst（按 sink-target 桶条件触发）

| Skill | 漏洞类型 | 主要 sink |
|---|---|---|
| audit-analyst-rce | rce | `child_process.exec/spawn`, `eval`, `new Function`, `vm.runIn*`, dynamic `require` |
| audit-analyst-sql-injection | sql_injection | mysql/pg 拼接、`knex.raw`, `sequelize.query`, `prisma.$queryRawUnsafe`, TypeORM raw |
| audit-analyst-nosql-injection | nosql_injection | Mongoose `find(req.body)`, `$where`, NoSQL operator 注入 |
| audit-analyst-prototype-pollution | prototype_pollution | `lodash.merge/set`, `_.defaultsDeep`, `mixin-deep`, 直接 `__proto__` 写入 |
| audit-analyst-deserialization | unsafe_deserialize | `node-serialize.unserialize`, `funcster`, `serialize-javascript` 反向 eval |
| audit-analyst-ssrf | ssrf | axios/got/fetch/node-fetch/request/needle/superagent + `http(s).request` |
| audit-analyst-ssti | ssti | EJS / Handlebars(`{{{}}}` + `noEscape`) / Pug / Nunjucks 编译用户模板 |
| audit-analyst-path-traversal | path_traversal | `fs.readFile/writeFile/sendFile/createReadStream`, zip-slip (`adm-zip`/`tar`) |
| audit-analyst-xss | xss | `res.send/render` 未转义、`dangerouslySetInnerHTML`、`innerHTML`、模板原始输出 |
| audit-analyst-open-redirect | open_redirect | `res.redirect(req.query.url)` 等 |
| audit-analyst-auth-bypass | auth_bypass | 路由缺中间件、JWT `algorithms:['none']`/`jwt.decode` 未验签、CORS `*` + credentials、CSRF disable |
| audit-analyst-idor | idor | `req.params.id` 直查资源未做 ownership check |
| audit-analyst-regex-dos | regex_dos | `new RegExp(req.body.x)` 或显式 catastrophic backtracking |

`hardcoded_secret` / `weak_crypto` 由 Layer 1 直接出报告，不单独起 Analyst。

---

## 用法

```bash
# 完整审计
/audit /path/to/your-node-project

# 只跑 Phase 0-2（拿到 attack-surface + tier 分级），跳过 Analyst/PoC
/audit-quick /path/to/your-node-project

# 上次中断了，从 .audit/.phase 恢复
/audit-resume

# 只看某些目录
/audit /path/to/repo mode=targeted targets=services/payment,routes/admin
```

---

## 文件入口

- `/.claude/skills/audit-orchestrator/SKILL.md` — Controller 操作手册
- `/.claude/skills/audit-orchestrator/PHASE_GATES.md` — 各阶段产出硬要求
- `/.claude/skills/audit-orchestrator/ANTI_LAZINESS.md` — Controller 反偷懒清单
- `/tools/scan-sinks-js.py` — Phase 2 Layer 1 确定性 sink 扫描（`*.js / *.ts / *.mjs / *.cjs / *.jsx / *.tsx`）
- `/tools/tier-classifier-js.py` — Tier T1/T2/T3 分级
- `/schemas/finding.schema.json` — 全流水线统一 finding 数据结构

不要直接运行 `tools/*` 之外的 sub-agent。`/audit` 命令会代你调度。

<!-- minor formatting fix -->
