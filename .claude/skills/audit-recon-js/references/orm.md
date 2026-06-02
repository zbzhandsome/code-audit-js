# ORM — Mongoose / Sequelize / TypeORM / Prisma / Knex

## Mongoose

### 危险模式

```js
// NoSQL 注入：将 req.body 直接当 query 传
User.find(req.body);                          // P1
User.findOne({email: req.body.email, password: req.body.password});  // P0 ($ne 绕过)
User.find({$where: req.body.cond});           // P0
db.collection.runCommand({eval: ...});        // P0
```

防御：
- `mongoose.Schema(...)` 严格 schema → 字段只能是定义类型
- `mongo-sanitize` / `express-mongo-sanitize` 中间件清洗 `$` `.` 前缀
- 使用 `String(req.body.email)` 强制类型

### 控制驱动

`req.params.id` 直接喂 `User.findById(req.params.id)` → IDOR：
没有 `if (resource.userId !== req.user.id)` 检查 = idor bucket。

---

## Sequelize

### 危险模式

```js
sequelize.query(`SELECT * FROM users WHERE id = ${id}`);   // P1 SQL 注入
sequelize.query("...", { replacements: {id} });            // 安全
User.findAll({ where: { name: { [Op.like]: req.query.q } } });  // 一般安全
User.findAll({ where: req.body });                          // P1（attacker 可注 Op.gt 等）
sequelize.literal(`some ${untrusted} sql`);                 // P1
```

### 控制驱动

`Sequelize.literal()` 几乎总是 P0 - 任何来自 `req.*` 的字符串走 literal 就是注入。

---

## TypeORM

### 危险模式

```ts
// 原生 query 拼接
manager.query(`SELECT * FROM users WHERE id = ${id}`);    // P1
dataSource.query("SELECT ...", [param]);                  // 参数化，安全

// QueryBuilder
repo.createQueryBuilder("u")
    .where(`u.email = '${req.body.email}'`)              // P1（拼接）
    .where("u.email = :email", {email: req.body.email}); // 安全（占位符）
```

### 默认安全形式

```ts
repo.findOne({ where: { id: req.params.id } });   // 安全 — TypeORM 自动参数化
repo.findOne({ where: req.body });                // 不安全 — 用户控 where 字段
```

---

## Prisma

### 危险模式

```ts
prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`);   // P0 — Unsafe 字面意思
prisma.$executeRawUnsafe(...);                                     // P0
prisma.$queryRaw`SELECT ... ${id}`;                               // 安全（tagged template，自动参数化）
prisma.user.findMany({ where: req.body });                        // 不安全（用户控 where）
prisma.user.findMany({ where: { id: req.params.id } });           // 安全
```

Prisma 的 `$queryRaw` 模板字符串和 `$queryRawUnsafe` 字符串拼接版本是两个完全不同的安全等级。
Recon 必须区分。

---

## Knex.js

### 危险模式

```js
knex.raw(`SELECT * FROM users WHERE id = ${id}`);    // P1
knex.raw('... ?', [id]);                              // 安全
knex('users').where('id', req.params.id);             // 安全（自动参数化）
knex('users').whereRaw(`id = ${id}`);                 // P1
```

`knex.raw` / `whereRaw` / `orderByRaw` 都是危险家族。

---

## 通用判断（写到 sink-targets.json）

| 模式 | 默认 priority |
|---|---|
| `$queryRawUnsafe` / `$executeRawUnsafe` | P0 |
| `Sequelize.literal(<user>)` | P0 |
| 原生 query 字符串拼接 (任何 ORM) | P1 |
| QueryBuilder 拼接 | P1 |
| `find(req.body)` 不限制字段 | P1 |
| `where: { id: req.params.id }` | 安全（不进 bucket） |
| `findById(req.params.id)` 但无 ownership check | idor bucket，P1 |

Recon 只标记候选，**不做 ownership 判定** — 留给 Analyst。
