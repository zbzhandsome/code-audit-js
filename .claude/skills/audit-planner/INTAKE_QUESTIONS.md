# INTAKE_QUESTIONS.md — Stage 1 六问 (JS/Node.js 审计)

> 任何审计动作之前，Planner 必须用这六问把范围逼到具体。
> "尽量审一下" 是答非所问，不接受。

---

## Q1 — 审计范围（What to audit）

候选答案空间：

- [A] 全仓 (`PROJECT_ROOT`) 全部源码
- [B] 单个 package（monorepo 子包）：`packages/<name>/`
- [C] 特定路径列表（`MODE=targeted`，由用户指定）
- [D] 仅业务代码，排除 SDK/lib 类目录
- [E] 仅 server-side（排除 `src/client`、`src/web`、`src/ui`、`pages/[^api]/`）
- [F] 仅前端（排除 server-side handler）—— **罕见**，要再确认

默认（MODE=quick）：[A]，但 SKIP `__tests__` `tests` `examples` `docs` `*.stories.*`。

---

## Q2 — 漏洞类型（Threats of interest）

列出感兴趣的 14 类（按 metric 默认全开 P0/P1）：

| ID | 漏洞类型 | 默认开启条件 |
|---|---|---|
| 1 | rce | 总是 |
| 2 | sql_injection | 任一 SQL ORM/driver 命中 |
| 3 | nosql_injection | mongoose 命中 |
| 4 | prototype_pollution | lodash 命中 OR Express + body-parser |
| 5 | unsafe_deserialize | node-serialize/funcster/serialize-javascript 命中 |
| 6 | ssrf | axios/got/node-fetch/http(s) 命中 |
| 7 | ssti | ejs/handlebars/pug/nunjucks 命中 |
| 8 | path_traversal | 总是 |
| 9 | xss | 任一 web framework 命中 |
| 10 | open_redirect | 任一 web framework 命中 |
| 11 | auth_bypass | route_count > 0 |
| 12 | idor | route_count > 0 AND model_count > 0 |
| 13 | regex_dos | 总是 |
| 14 | xxe | libxmljs/xml2js 命中（罕见） |

加上 P0 关键字层面的 `hardcoded_secret` 和 `weak_crypto` 由 Layer 1 直接报。

如果用户明确说"只看认证"，仍然不能去掉 unsafe_deserialize / prototype_pollution，因为这些会绕过认证 — 反 sycophancy 强制保留。

---

## Q3 — 技术栈（Stack）

从 `metrics.json.frameworks` 读，不必问用户。但要在 plan 里展示：

```
Backend framework: <express | koa | fastify | nestjs | hapi | nextjs | none>
ORM:               <mongoose | sequelize | typeorm | prisma | knex | mysql | pg>
Template engine:   <ejs | handlebars | pug | nunjucks | none>
Auth lib:          <jsonwebtoken | passport | next-auth | session>
HTTP client:       <axios | got | node-fetch | request | superagent>
Risky dep:         <lodash | vm2 | node-serialize | ...>
TypeScript:        <yes | no>
Monorepo:          <yes | no>
```

如果 framework 检测全是 false（CLI 工具或 lib），**这条信息本身值得问用户**：

- "看起来这是一个无 web framework 的项目，是 CLI / SDK 还是检测漏了？"

---

## Q4 — 已有安全措施（Defenses present）

列出 Recon 应该重点找的现有防御。Planner 阶段是 placeholder，Recon 会真扫：

- helmet 中间件
- cors 中间件（origin 白名单）
- csurf / express-csrf
- rate-limit（express-rate-limit / fastify-rate-limit）
- joi / zod / yup / class-validator (输入校验)
- DOMPurify / sanitize-html（输出净化）
- jsonwebtoken `algorithms:[]` 显式白名单
- bcrypt rounds ≥ 10
- httpOnly + secure + sameSite cookie 配置
- mongo-sanitize / express-mongo-sanitize
- helmet-csp / Content-Security-Policy header

---

## Q5 — 资源约束（Budget）

```
EALOC total: <from tier-classification>
Analyst count: <how many vuln types pass threshold>
Wall-time budget (estimated): EALOC * 0.0015 sec ≈ N min
```

如果 EALOC × 0.6 / num_analysts < 1500，必须裁剪。规则：
1. 先砍 P2 类（regex_dos, weak_crypto Analyst 化…）
2. 再砍 P1 中 framework 不强匹配的（例：projet 是 prisma 的，砍 sequelize/typeorm 路径）
3. **永远不砍 P0**

---

## Q6 — 交付物（Deliverable）

默认：`.audit/audit-report.md`（含 Executive Summary / Findings / Methodology / Limitations / Appendix）+ 同义 JSON。

可选 add-ons（`MODE=full` 时问用户）：
- [ ] PoC 视频/录屏 → 不支持
- [ ] OWASP Top 10 mapping → 默认包含（finding.owasp_ids）
- [ ] CVSS v3 评分 → 默认包含（severity 间接对应）
- [ ] 修复 PR 草稿 → 不支持
- [ ] 单独导出 critical/high 列表给 ticketing 系统 → 默认在 audit-report.json 里

---

## 默认值表（MODE=quick / 跳问）

| 问 | 默认 |
|---|---|
| Q1 范围 | 全仓 + Rule 0 SKIP |
| Q2 漏洞 | 上面 14 类，按命中条件自动开关 |
| Q3 技术栈 | 来自 metrics.json |
| Q4 防御 | placeholder，Recon 实扫 |
| Q5 budget | 自动按 EALOC 公式分配 |
| Q6 交付 | audit-report.md + audit-report.json |
