# Next.js — Recon reference

Next.js 有两套路由：**Pages Router**（`pages/`）和 **App Router**（`app/`）。两套都要扫。

## Pages Router — `pages/api/**/*.ts(x)?`

```ts
// pages/api/users/[id].ts
import type { NextApiRequest, NextApiResponse } from 'next';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === 'GET') {
    // ...
  }
}
```

- 路径 = 文件路径去掉 `pages/api` 前缀，`[param]` 转 `:param`
- `req.query` / `req.body` / `req.cookies` 是 source
- **没有内置 auth 中间件** — Next 没有 Express 那种 `.use()` 链。auth 一般在 handler 内手动调或用 `next-auth` 的 `getServerSession`
- 如果 handler 直接处理业务逻辑而不是 `await getServerSession()` 或类似 → auth_bypass

## App Router — `app/**/route.[tj]s`

```ts
// app/api/users/[id]/route.ts
export async function GET(request: Request, { params }: { params: { id: string } }) { ... }
export async function POST(request: Request) { ... }
```

- 路径 = 文件路径去掉 `app` 前缀，`[param]` → `:param`
- `request.json()` / `request.formData()` / `request.headers` / `params` 是 source
- 同样没有内置 auth — 看 `auth()` from next-auth、JWT 验证或 Authorization header 解析

## Middleware — `middleware.ts`

```ts
// middleware.ts (root)
export function middleware(request: NextRequest) { ... }
export const config = { matcher: ['/api/:path*'] };
```

→ 这是全局中间件，**所有匹配 matcher 的路径都过这里**。Recon 必须读 middleware.ts，
把 matcher 列表存到 source-map 全局字段：

```json
{
  "global_middleware": [
    {
      "file_path": "middleware.ts",
      "matcher": ["/api/:path*"],
      "intent": "auth"  // 或 "rewrite", "redirect", "logging" — Recon 推断
    }
  ]
}
```

## getServerSideProps / getStaticProps

```ts
export async function getServerSideProps(context) {
  // context.req, context.query, context.params 都是 source
}
```

Pages Router 的 SSR 入口同样接收用户输入。**算 entry point**。

## Server Actions (App Router 13.4+)

```ts
'use server'
async function deleteUser(formData: FormData) { ... }
```

→ entry point。`formData` 是 source，**没有路由签名所以容易漏**。
Recon 用 ripgrep 扫 `'use server'` directive。

## Layer 1 patterns 的命中映射

`scan-sinks-js.py` 的 `module.exports = async function handler` 和 `export async function GET/POST...` 模式覆盖了 Pages 和 App Router。但 Server Actions 的 `'use server'` 需要 Recon 在 Layer 3 单独 grep:

```bash
rg -n -g '*.{ts,tsx,js,jsx}' --glob '!**/node_modules/**' \
  -e "^['\"]use server['\"]" \
  "$PROJECT_ROOT"
```

## 防御信号

- `next-auth`：用 `getServerSession()` / `auth()` 验证 → auth defense
- `jsonwebtoken` 直接验证 Authorization header → auth defense
- `next-rate-limit` 或类似 → rate-limit defense
- `dompurify` / `isomorphic-dompurify` → XSS defense
- `helmet` 在 next.config.js headers() 里 → header defense
