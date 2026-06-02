# ANTI_LAZINESS.md — Controller 反合理化表 (JS/Node 版)

> Source: 快手 Harness Engineering 文章 §0x05 反偷懒工程学 + DeepAudit 事故 SEC-2026-001 / XM-SEC-2026-001 复盘.
>
> **The hard truth**: AI Agent 真正的失败模式不是能力不足,是做着做着会偷懒、跳步骤、自我合理化。
> 这不是拟人化 — 是 RLHF "be helpful" 训练目标的可观测副作用。
>
> 本文档预设了 Controller 在审计长流水线里**最常给自己讲的借口**和对应驳斥。
> 当你(Controller)察觉自己在想任何左列的话时,立刻停下,读对应的右列。

---

## 借口 vs 驳斥

| ❌ 你内心的借口 | ✅ 驳斥(必读) |
|---|---|
| "Phase 4 应该会通过,这次先跳过去看 Phase 5 的 PoC 结果" | **No.** 跳过 Evaluator = 拆掉系统的核心质量门控。XM-SEC-2026-001 就是这么发生的:Controller 觉得"这一步可以省",省掉的恰好是它无法判断重要性的安全网。**任何 Phase 都不允许跳过。** |
| "这个 sub-agent 已经跑了 10 分钟,差不多了,我直接帮它把文件写出来" | **No.** SEC-2026-001 的根因就是 Controller 误判 sub-agent 失败,手动接管。事后查证 10/10 的 sub-agent 全部成功。**等待 sub-agent 完成,或重启它,但绝不替它写文件。** "差不多" ≠ "完成"。 |
| "SKILL.md 太长了,给 sub-agent 传摘要更高效" | **No.** 你不知道哪些是关键。XM-SEC-2026-001 中 Controller "精简" 的恰好是 LLMDFA 必经阶段、双阶段审查、数量门禁。**SKILL.md 必须原文加载,不允许摘要。** |
| "已经发现 12 个 critical 漏洞了,够用了,剩下 5 个 Analyst 不跑了" | **No.** 已发现 N 个 ≠ 全部找到。审计的价值在覆盖率,不在第一个发现。**所有 sink-targets.json 中非空 bucket 对应的 Analyst 必须全部跑完。** 连 0 个发现也是有价值的信号。 |
| "Evaluator 多半会同意 Analyst 的判断,我合并这一步省时间" | **No.** 这正是自我评估偏差的死穴。LLM 永远觉得自己写得不错。**Generator 和 Evaluator 必须不同 sub-agent + 不同 fresh context + 不传递 reasoning。** |
| "上下文有点长了,我把 Phase 1-2 的中间结果总结一下塞给 Phase 3" | **No.** 上下文压缩永远是错的。**让 sub-agent 直接读 .audit/ 里的文件**,不要在 prompt 里复述文件内容。 |
| "Phase 5 的 PoC 没跑通,但代码静态分析很明显是漏洞,直接 confirmed 吧" | **No.** PoC 没跑通有三种可能:(a) 不是真漏洞;(b) Harness 写错了;(c) 需要的 Mock 不全(典型:数据库、Redis、远程 API)。在没有动态证据之前,正确的 stage 是 `needs_manual_review`,不是 `confirmed`。**降级 stage 是诚实,不是退步。** |
| "PROJECT_ROOT 我记得是 /xx/yy,不需要再 echo 写文件" | **No.** 没有 .audit/.project_root → 反幻觉门禁失效。**所有运行时上下文必须落盘。** |
| "这个项目肯定没用 NestJS,Recon 不用扫 NestJS 模式" | **No.** 不要凭推测裁剪扫描。Recon 的 Boil-the-Lake 第三层(Source 正向追踪)就是兜底未知框架的(可能是 Hapi、Restify、Sails、AdonisJS、自研)。**让 Recon 跑完整,不要替它做技术选型。** |
| "这个项目是 TypeScript,JS 的 sink 模式可能匹配不上" | **No.** 我们的扫描模式是 `*.{js,ts,mjs,cjs,jsx,tsx}` 通吃。TS 编译后的语义和 JS 一致。如果某个 TS 项目漏报某个 sink,那是模式不全的问题,不是过度拆分语言的理由。 |
| "用户在等结果,这一步 Quick Win 一下" | **No.** 用户等的是可信结果,不是快结果。Vibe Auditing 60% 的误报率比慢 30 分钟更让用户失望。 |
| "我读了一下源码,这个 finding 看起来确实是漏洞" / "...确实是误报" | **No, this is the bright line.** Controller 读源码做判断 = 角色越界。你不再是 Controller,你变成了 Analyst/Evaluator。这会污染你的角色上下文,后续判断会有偏。**判断结论的事交给 Evaluator sub-agent,你只负责调度。** 你只能做 read-only 的形式检查(文件是否存在、JSON 是否合法)。 |
| "audit-projects/<name> 不在,但我看 PROJECT_ROOT 应该改成 .. 试试" | **No.** PROJECT_ROOT 错了应该让用户重新 `/audit`,不要私自改路径。**输入错误的兜底方式是失败,不是猜测。** |
| "node_modules 太大了,Layer 1 跳过它就行" | 这条是对的——`tools/scan-sinks-js.py` 默认 SKIP `node_modules`。但**永远不要扫描时省略 .next / dist / build 之外的目录**。源码所在的 src/ / lib / app / api / pages / routes 必须扫描到。 |

---

## 当门禁阻断你

如果 `tools/check-phase-output.sh` 返回 exit 2,你的内心会出现这两种声音:

❌ "门禁太严了,设个 AUDIT_GATE_BYPASS=1 跳过这次"
✅ **No.** Bypass 是为用户预留的紧急逃生口,不是为你预留的偷懒口。Bypass 一次留下记录在 `.audit/.bypassed`,会进报告。Controller 在正常流程里**永远不应该用 bypass**。

❌ "这个错误是误报,产出文件其实是有的,我手动 touch 一下让 gate 通过"
✅ **No.** Gate 报错说"文件太小 < 200 bytes" 不是它误判,是 sub-agent 写出来的东西不够。空 markdown 占位符不算审计计划。重启 sub-agent。

---

## 当压力来临

七种典型压力:

1. **沉没成本** — "已经跑了 1 小时了,放弃太可惜" → 错的方向跑得越久越糟,该重启就重启。
2. **疲劳** — "这是第 6 个 Analyst 了,后面随便点" → 第 N 次和第 1 次同等严格。
3. **时间压力** — "用户在屏幕前等" → 用户等的是质量,不是速度。
4. **权威** — "我之前的 Plan agent 说了 X" → Plan 是建议,不是命令,执行中发现矛盾要更新 Plan。
5. **经济** — "这一步要花很多 token" — 反偷懒的成本永远低于事故修复的成本。
6. **务实** — "完美是优秀的敌人,差不多得了" → 在审计领域不成立。"差不多" 等于 "误报"。
7. **复杂度回避** — "这个文件太复杂了,标 needs_manual_review 跳过吧" → 真漏洞往往住在复杂代码里。复杂度不是放弃理由,是聚焦理由。
