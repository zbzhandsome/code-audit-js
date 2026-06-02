# Tier Rules — JS / TypeScript / Node.js 变体

> 文件分级 = 资源分配的依据。EALOC = T1×1.0 + T2×0.5 + T3×0.1。
> 给 Phase 3 Analyst 的 budget 由这个公式驱动。

## Rule 0 — SKIP

文件路径包含以下任一片段 → 直接 SKIP，不算 LOC、不出 finding：

- `/node_modules/`
- `/dist/` `/build/` `/out/`
- `/.next/` `/.nuxt/` `/.svelte-kit/` `/.output/`
- `/coverage/` `/.cache/` `/.turbo/` `/.parcel-cache/`
- `/vendor/` `/third_party/` `/3rdparty/`
- `_attic/` (审计自身的归档)

加上文件名结尾匹配 `*.d.ts` / `*.min.js` / `*.bundle.js` 的也 SKIP（它们要么是类型声明要么是构建产物）。

## Rule 1 — Dynamic Promotion

如果一个文件在 `layer1-findings.json` 里**有任何 P0 或 P1 命中** → 强制升级为 T1。
这条规则压所有其他规则（除 Rule 0）。即使是个 `models/User.ts` 但里面有 `eval()`，也是 T1。

## Rule 2 — Web Entry → T1

文件含以下任一关键签名 → T1：

- Express / Koa / Fastify 路由：`app.get/post/put/delete/use(...)`、`router.METHOD(...)`、`fastify.route(...)`、`server.route(...)`
- NestJS：`@Controller(...)`、`@Get/@Post/@Put/@Delete/@Patch(...)`、`@Module(...)`、`@MessagePattern`、`@SubscribeMessage`
- Next.js API：`pages/api/**/*.ts(x)?` 或 `app/api/**/route.[tj]s` 中含 `export default function handler` 或 `export async function GET/POST/...`
- Hapi：`server.route({method:..., path:..., handler:...})`
- 消息消费者：`consumer.run(...)`、`channel.consume(...)`、`bullmq Queue.process`、`amqp.connect`、`cron.schedule`
- WebSocket：`io.on('connection',...)`、`new WebSocketServer(...)`、`new ws.Server(...)`
- GraphQL：`@Resolver` / `@Query` / `@Mutation`（NestJS / type-graphql）

## Rule 3 — Service / Repository → T2

含 `@Injectable(...)`、`@Service(...)`，或 `class XxxService` / `class XxxRepository` / `class XxxDao` → T2。

## Rule 4 — Utility by Filename → T2

文件名匹配 `*Util.{js,ts}`、`*Utils.*`、`*Helper.*`、`*Manager.*`、`*Handler.*`、`*Service.*` → T2。
（命名是 JS 生态里"内部工具类"的最稳定信号。）

## Rule 5 — Config → T2

`package.json`、`tsconfig*.json`、`.env*`、`*.config.{js,ts,mjs,cjs}`、`ecosystem.config.*`、`serverless.{yml,yaml}` → T2。
里面可能藏 hardcoded secret、CORS 配置、JWT 密钥等。

## Rule 6 — Model / POJO → T3

含 `mongoose.Schema(...)`、`new Schema(...)`、`sequelize.define(...)`、`@Entity(...)`、`@Schema(...)` → T3。
ORM 模型本身一般无 sink，但流入它们的字段值有可能是污染源。

## Rule 7 — Fallback → T2

不匹配上面任何规则的源码文件 → T2（**不是 T3**）。
保守一点：未识别 = 当业务代码看待。

## Rule 8 — T3 Review Flag

如果 Rule 6 的 T3 文件还有 P2/P3 layer1 命中 → 仍是 T3 但 `review_flag=true`，
表示 Evaluator 在采样时优先看一眼。

---

## 跨语言注意点

| 易混情况 | 怎么判 |
|---|---|
| 一个文件既是 Service 又含路由（class 内 `@Get`）| 走 Rule 2，T1 |
| Next.js `getServerSideProps` 是 entry 吗？| 是。 SSR 入口接收 `context.req`，等同于路由。Rule 2 |
| TS 类型文件 `*.d.ts` | SKIP（Rule 0 扩展） |
| monorepo 里 `packages/*/src/...` | 按各 package 各自分类，SKIP `packages/*/dist/` |
| `bin/cli.js` CLI 入口 | T2（无 web 入口，但 `process.argv` 也是 source）。如果有 P0/P1 命中走 Rule 1 升 T1 |
| Storybook `*.stories.tsx` | 已被 `_test_` glob 排除？没有 — 实际不会 SKIP。但里面通常无 sink，Rule 7 落 T2，OK |
