# Strategy Modes — 四模式

> Stage 2 把六问的初稿用四模式撕一遍。不是投票，是综合。

## Mode A — Expand

问："还差什么没看？"

JS 项目最容易遗漏的扩展点：

- **中间件链** — 路由级 auth 看起来全，但 `app.use(...)` 早期挂的某个中间件可能跳过了 auth（typical pattern: `/api` 全局 auth 中间件，但 `/health`、`/_internal`、`/metrics` 提前 short-circuit）
- **Express subapp / mountpath** — 子 router 上的 auth 不一定继承
- **Next.js middleware.ts** + API routes 双重路由层 — 都要扫
- **monorepo `packages/*/dist/`** 是构建产物 SKIP，但 `packages/*/src/` 是真源码，**这个边界要明确告诉 Recon**
- **Worker / queue consumer** — Express 只是 HTTP 入口的一种，BullMQ job 的 payload 也是 attacker-controlled
- **`req.headers`** — 比 `req.body` 更容易被忽视，但同样是 source（典型：`X-Forwarded-For` 影响 IP 校验，`Origin` header 影响 CORS 决策）
- **第三方 webhook 入口** — Stripe/Slack/GitHub webhook handler 通常不挂普通 auth 中间件
- **GraphQL** — Apollo Server / NestJS GraphQL 的 resolver 是另一组路由，但常被审计漏掉

## Mode B — Curated Expand

从 Mode A 的扩展候选里挑 **2-3 个高杠杆**。判据：

1. 历史上同栈漏过的（看 `FALSE_POSITIVE_CASES.md` 或常识）
2. 一旦命中就是 critical 的（RCE/auth bypass）
3. 不在原始 plan 内但 framework signal 强

例：lodash + Express + body-parser 同时存在 → prototype_pollution Curated 必加。

## Mode C — Hold

哪些范围**正好**对，不动。要写出"没动"的理由，否则就是默认偷懒。

例："Hold ssti — 项目用 `res.render('foo', {data})` 但 EJS templates 都是预定义文件名，不接受用户输入命名 → 实际不会有 SSTI。Recon 仍扫，但无需 P0 加权。"

## Mode D — Shrink

JS 项目最容易过度审计的点：

- **过度看 `node_modules/.bin`** — 已 SKIP
- **`*.test.ts` `*.spec.ts`** — 已默认 SKIP
- **TS 类型声明 `*.d.ts`** — 已 SKIP（无运行时语义）
- **`scripts/` 目录** — 通常是构建/部署脚本，多半运行在受控环境，缩到 T3
- **demo/example 子目录** — 教程代码，缩到 T3

但**保守缩**：宁可多扫 1000 行 T3，也不要漏掉一个 `scripts/migrate.js` 里的 `child_process.exec`。

---

## 综合产出格式

```
## Strategy

Dominated by: <Expand | Curated Expand | Hold | Shrink>
Why: <一句话>

Adjustments vs Stage 1 draft:
- Expand: <加了什么>
- Shrink: <删了什么>
- Hold: <保留什么并解释>

Risks accepted: <我们决定不看的部分及理由>
```
