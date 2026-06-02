# 14 项 JS / Node.js 防御 checklist

> Phase 4 Evaluator 用这份清单核对每个 raw finding 的"是否有现成防御"。
> 不是穷举，是覆盖 80% 的高频防御。如果一个 finding 命中以下任一并且**真的生效**，
> 应当倾向 `false_positive`。

---

## D1 — 输入校验（Schema validator）

| 库 | 看什么 |
|---|---|
| `joi` | `Joi.object({...}).validate(req.body)` 调用 + 之后 `if (error) return ...` |
| `zod` | `MySchema.parse(req.body)` 或 `safeParse` + 错误处理 |
| `yup` | `schema.validate(...)` + abort early |
| `class-validator` (NestJS) | `@IsString` `@IsEmail` `@MinLength` 等 + `ValidationPipe({whitelist: true})` |
| Fastify schema | route 选项 `schema: { body: {...} }` |
| Express `express-validator` | `body('x').isEmail()` + `validationResult(req)` |
| `ajv` | `validate(req.body)` 显式调用 |

**关键**：`whitelist: true` / `stripUnknown: true` / `forbidNonWhitelisted: true` 是 prototype_pollution 的强防御。

## D2 — Mongo 查询参数白名单 / sanitize

- `express-mongo-sanitize` 中间件 → 全局清掉 `$`、`.` key
- `mongo-sanitize` 调用：`sanitize(req.body)` 显式
- `String(req.body.email)` 强转 → 一定程度防 NoSQL 操作符注入
- mongoose schema 严格定义 + `strict: true`（默认就是 true）

## D3 — SQL 占位符 / 参数化

- mysql/pg：`?` / `$1` 占位符 → 安全
- sequelize：`replacements: {x}` → 安全
- knex：`.where('id', x)` 或 `knex.raw('... ?', [x])` → 安全
- prisma：tagged template `$queryRaw\`SELECT ${x}\`` → 安全
- TypeORM：`.where("u.id = :id", {id})` → 安全

## D4 — 路径白名单 / `path.normalize` + 前缀检查

- `path.resolve(base, p).startsWith(base + path.sep)` → 防 path traversal
- `lodash.escapeRegExp` 之类辅助
- 显式枚举允许的文件名（`['en.json', 'zh.json']`）
- `serve-static` / `express.static` 自身有路径夹紧（仍然要看 `root` 配置）

## D5 — Auth middleware（认证）

- `passport.authenticate('jwt', {session: false})` 在路由声明前挂载
- `next-auth` 的 `getServerSession()` 在 handler 头部检查
- `@UseGuards(JwtAuthGuard)` 在 NestJS 控制器
- Next.js `middleware.ts` matcher 覆盖此路径
- 自研 `requireAuth` 中间件（看实现：JWT 验签是否完整、`secret` 是否硬编码）
- Fastify `preHandler: [authPreHandler]` 设置

## D6 — Authorization（授权 / ownership / role）

- `@Roles('admin')` + `RolesGuard`
- 显式 `if (resource.userId !== req.user.id)` 检查
- ORM where 子句中包含 `userId: req.user.id`（典型 IDOR 防御）
- `casl` / `accesscontrol` / `rbac` 库的 `can()` / `permit()` 调用

## D7 — JWT 算法白名单

- `jwt.verify(token, secret, { algorithms: ['HS256'] })` ← `algorithms` 字段必须显式
- `jwt.verify(token, secret)` 没有 algorithms 字段 → **危险**（默认行为容许 alg=none 之类的旧 cve 已修，但仍属 P2）
- `jwt.decode(token)`：**不验签**，纯解码 — 不能算 auth defense

## D8 — CORS 严格

- `cors({ origin: 'https://x.com' })` 显式 origin → 安全
- `cors({ origin: '*', credentials: true })` → P0 不安全
- `cors({ origin: '*' })` 但 cookie session 不开启 credentials → 中等
- 自研 CORS handler 看 `Origin` 是否走白名单

## D9 — CSRF token

- `csurf` / `csurf-fastify` 中间件挂载（注意 `csurf` 已 deprecated，但仍在用）
- 自研 double-submit cookie 校验
- SameSite=Strict cookie + 仅接受 cookie 认证 → 部分缓解 CSRF
- 仅 JWT Authorization header（不带 cookie）→ CSRF 不适用

## D10 — Helmet / Security headers

- `app.use(helmet())` → 一组安全 header（CSP / X-Frame-Options / X-Content-Type-Options 等）
- 自研设置 CSP header
- Next.js `next.config.js` headers() 函数

注：helmet 主要防 XSS / clickjacking 表层，不是 SQLi/RCE 的有效防御。

## D11 — 输出转义（XSS 防御）

- 模板引擎默认 escape：EJS `<%=` 安全 / `<%-` 危险；Handlebars `{{x}}` 安全 / `{{{x}}}` 危险
- React JSX `{x}` 自动 escape；`dangerouslySetInnerHTML` 危险
- Vue `{{x}}` 安全；`v-html` 危险
- `dompurify` / `isomorphic-dompurify` / `sanitize-html` 显式净化

## D12 — Rate limit / brute-force protection

- `express-rate-limit`、`fastify-rate-limit`、`@nestjs/throttler`
- Cloudflare / WAF 层面限速（不在代码里看不到，注 `defenses_present: ["cloudflare-rate-limit (assumed)"]`）

## D13 — 命令拼接的防御

- `child_process.execFile(cmd, args[])` 替代 `exec(cmd + args)` → args 数组形式参数化
- `spawn(cmd, [arg1, arg2])` → 同上
- 命令白名单（`if (!ALLOWED_CMDS.includes(req.body.cmd)) throw ...`）
- shell-quote / shell-escape 库

## D14 — 反序列化 / 危险动态代码

- `JSON.parse` (而非 `node-serialize.unserialize`) → JSON.parse 本身安全
- 编译模板时 user 数据走 escape，不进 template 主体
- `vm2` 已被弃用且有逃逸 CVE — 出现 `require('vm2')` 即标 P1
- 没有 `eval`、`new Function`、`vm.runIn*` 在涉及 req.* 的代码路径上 → 安全
- 没有 `lodash.merge({...}, req.body)` 而用 `Object.assign({}, defaults, validatedData)` → 较安全（但仍不及白名单 schema）

---

## 适用矩阵（哪些 defense 适用于哪些 vuln_type）

| Defense \ Vuln | rce | sqli | nosqli | proto-poll | deser | ssrf | ssti | path | xss | open-redir | auth | idor | regex | xxe |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| D1 schema validator | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | | | ✓ | |
| D2 mongo sanitize | | | ✓ | ✓ | | | | | | | | | | |
| D3 SQL placeholder | | ✓ | | | | | | | | | | | | |
| D4 path whitelist | | | | | | ✓ | | ✓ | | | | | | |
| D5 auth | | | | | | | | | | | ✓ | ✓ | | |
| D6 authz / ownership | | | | | | | | | | | ✓ | ✓ | | |
| D7 JWT algos | | | | | | | | | | | ✓ | | | |
| D8 CORS strict | | | | | | | | | | | ✓ | | | |
| D9 CSRF | | | | | | | | | | | ✓ | | | |
| D10 helmet/CSP | | | | | | | | | ✓ | | | | | |
| D11 output escape | | | | | | | ✓ | | ✓ | | | | | |
| D12 rate limit | ✓ | | | | | ✓ | | | | | ✓ | | ✓ | |
| D13 cmd execFile/whitelist | ✓ | | | | | | | | | | | | | |
| D14 no eval/vm2/merge | ✓ | | | ✓ | ✓ | | ✓ | | | | | | | |

只勾选**适用**的 defense 时才在 evaluator_notes 里勾上。例如评判一个 SSRF finding 时不需要列 D9 CSRF。
