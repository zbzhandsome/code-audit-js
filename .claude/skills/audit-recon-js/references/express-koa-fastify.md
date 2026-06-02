# Express / Koa / Fastify — Recon reference

## Express 4.x / 5.x

### 路由发现

```js
// 1. 直接 app.METHOD
app.get('/path', handler);
app.post('/path', mw1, mw2, handler);

// 2. Router
const router = require('express').Router();
router.get('/users/:id', handler);
app.use('/api', router);  // mountpath！上一行的 /users/:id 实际是 /api/users/:id

// 3. app.use 单独挂中间件
app.use(authMiddleware);
app.use('/admin', adminAuth);

// 4. app.METHOD 链式
app.route('/book').get(...).post(...).put(...);
```

记录到 source-map 时，**path 必须把 mountpath 拼接上**（`/api` + `/users/:id` = `/api/users/:id`）。

### 中间件链识别

```js
app.use(helmet());
app.use(cors({origin: 'https://x.com'}));
app.use(rateLimit({windowMs: 60000, max: 100}));
app.use(express.json());
app.use(passport.initialize());
app.use('/api', passport.authenticate('jwt', {session: false}));
```

控制驱动审计要找：
- helmet 缺失 → P3 提示
- cors origin: '*' AND credentials: true → P0 (auth_bypass)
- 没有任何 auth middleware AND 路由直接挂 controller → P1 (auth_bypass)
- csurf 缺失（仅当有表单/cookie auth）→ P2

### Source 提取

```js
req.body         // 主要 source
req.query        // URL 参数
req.params       // 路由参数
req.headers      // header
req.cookies      // 需要 cookie-parser
req.files        // 需要 multer / multiparty
req.session      // 需要 express-session — 信任级别中
req.user         // 已认证用户对象 — 信任但仍可能 IDOR
```

---

## Koa 2.x

### 路由发现

```js
const Router = require('@koa/router');
const router = new Router();
router.get('/users/:id', async (ctx) => { ... });
app.use(router.routes());
app.use(router.allowedMethods());
```

### 中间件

```js
app.use(async (ctx, next) => { ... await next(); });
```

### Source 提取

```js
ctx.request.body      // 主要 source（需要 koa-body / koa-bodyparser）
ctx.request.query
ctx.params            // 由 router 注入
ctx.request.headers
ctx.cookies.get(name)
ctx.state.user        // 类似 req.user
```

---

## Fastify 4.x

### 路由发现

```js
fastify.get('/users/:id', handler);
fastify.post('/users', { schema: {...} }, handler);
fastify.route({
  method: 'GET',
  url: '/users/:id',
  handler,
  preHandler: [authPreHandler],
});
fastify.register(authPlugin);
```

### Source 提取

```js
request.body
request.query
request.params
request.headers
request.cookies
```

### Auth 检测

Fastify 推荐用 `preHandler` 钩子做 auth：

```js
fastify.addHook('preHandler', authHook);  // 全局
fastify.route({preHandler: [authPreHandler]});  // 路由级
```

→ Recon 应该把 `preHandler` 链记到 source-map 的 `auth_middleware` 字段。

### Schema 验证

Fastify 的 `schema` 选项是 JSON Schema 输入校验。如果一个路由声明了 `schema.body`，
**这是显著的防御信号** — 会大幅降低 prototype_pollution / type-confusion 风险。
记到 `auth_middleware: ["fastify-schema:body"]`。

---

## 跨框架的"Auth missing" 判断

Recon 不要试图判断 auth 是否真的能挡住攻击 — 那是 Evaluator 的事。
Recon 只判断：

| 信号 | 结论 |
|---|---|
| 路由所在文件没有 import passport / next-auth / jsonwebtoken / express-jwt / fastify-auth | 强 missing 信号 |
| 文件内有 import 但路由 chain 中无对应 mw | 中 missing 信号（可能在父 router） |
| 文件内有 import 且路由 chain 中有 mw | 不进 auth_bypass bucket |
| 父 app 全局 `app.use(auth)`，但本路由后置（在 auth 之后）声明 | 不进 bucket |
| 父 app 全局 `app.use(auth)`，但本路由声明在 auth.use(...) 之前的 source 行 | 进 bucket（声明顺序决定 mw 链）|

注意：Express 中间件是**声明顺序敏感**的。`app.use(auth)` 必须在 `app.use(routes)` 之前才生效。
Recon 在判断时如果文件结构不显然，标记 `priority="P2"` 让 Analyst 深查。
