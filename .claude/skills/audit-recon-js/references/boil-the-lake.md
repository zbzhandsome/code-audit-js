# Boil the Lake — 第三层 Source 正向追踪

> 即使 Layer 1 + 2 的框架规则全跑完，仍可能漏掉非主流框架的入口。
> Layer 3 不依赖任何"已知框架"，**纯从攻击者视角找用户输入**。

## 步骤

1. **Source ripgrep**（不限框架）：
   ```bash
   PROJECT_ROOT=$(cat .audit/.project_root)
   rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' \
     --glob '!**/node_modules/**' --glob '!**/dist/**' --glob '!**/build/**' \
     --glob '!**/.next/**' --glob '!**/test/**' --glob '!**/__tests__/**' \
     -e 'req\.(body|query|params|headers|cookies|files)\b' \
     -e 'ctx\.(request|params|query|cookies|headers)\.' \
     -e 'request\.(body|query|params|headers)\b' \
     -e 'process\.argv\b|process\.env\.' \
     -e 'context\.(req|request|params|query)\b' \
     -e 'job\.data\b|message\.value\b|msg\.content\b' \
     "$PROJECT_ROOT"
   ```

2. **Dedup**：用 layer1-findings.json + Layer 2 的 source-map 已知 file:line 集合做差集。

3. **Classify**：对每个新发现的 source，看上下文：
   - 在一个 function 体内 → 看 function 是不是 export 出去的；如果是 → 它的调用者就是入口
   - 在一个 cron / setInterval / queue 处理函数内 → queue source
   - 在一个 `(req, res) => {...}` 但没有匹配到 framework 路由声明 → 可能是 Hapi / Restify / 自研，标 framework=`unknown-web`

4. **Source-map append**：把新发现的入口加到 source-map.json，type=`unknown` 当真不知道时。
   不要因为 framework=unknown 就拒绝写。

## 队列 / 调度类 source

```bash
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' \
  --glob '!**/node_modules/**' --glob '!**/dist/**' --glob '!**/build/**' --glob '!**/.next/**' \
  -e 'cron\.schedule|node-cron|new\s+CronJob|@Cron\b' \
  -e 'consumer\.run|channel\.consume|amqp\.connect|kafka\.consumer' \
  -e 'new\s+(Worker|Queue)\b|bullmq|bull\.process|agenda' \
  -e 'io\.on\s*\(\s*[\047"]connection[\047"]|new\s+ws\.Server|new\s+WebSocketServer' \
  -e '@MessagePattern\b|@EventPattern\b|@Process\b' \
  "$PROJECT_ROOT"
```

每条命中都是潜在 entry — payload 通常来自外部（队列消息可能由别的服务下发，但只要可被 attacker 影响，就是 source）。

## 把 unknown 入口写入 sink-targets

如果 Boil the Lake 找到一个看似入口但 framework 字段无法填，比如：

```js
// src/internal/dispatch.js
exports.dispatchTask = function(payload) {
  // 直接喂给 ssti / rce / sql 的某个 sink
  return runScript(payload.command);
};
```

→ 把这条作为 control_driven 候选加进对应 vuln 的 bucket（rce / ssti / 等），priority="P1"，
framework="unknown"，pattern_id="layer3-source"。Phase 3 Analyst 拿到后会向上反查调用者。

---

## 不要做的事

- ❌ 不要因为 source 数量多就只挑前 N 条。Layer 3 设计就是兜底覆盖。
- ❌ 不要把 `process.env.X` 当用户输入（除非项目从远程拉取 .env）。env 是受控的。
- ❌ 不要把 `JSON.parse(fs.readFileSync(...))` 中的文件读取当用户输入（除非 path 来自 user）。
