# EALOC Formula

EALOC = **E**ffective **A**nalysis **L**ines **O**f **C**ode.
对一份审计来说，"实际需要看的代码量" ≠ 总 LOC，因为不同 Tier 的文件价值不同。

```
EALOC = T1_LOC × 1.0  +  T2_LOC × 0.5  +  T3_LOC × 0.1
```

公式直接来自 article 1（资源纪律）。

## Phase 3 Analyst budget

```
agent_budget_files = ceil(EALOC / 15000)  clamped to [1, 8]
```

每个 Analyst 大约能在一次 sub-agent 调用里看 ~15k EALOC。budget 大于 8 的项目就是大单体了，不再加 Analyst 反而切片更精细（按 vuln_type 切而非按 LOC 切）。

## EALOC token budget per Analyst

```
ealoc_token_budget(analyst_i) = total_ealoc * (priority_weight_i / sum_weights) * 0.6
```

- 0.6 系数 = Phase 4 Evaluator 和 Phase 5 PoC 留出来的 40% 储备。
- priority_weight：P0=3, P1=2, P2=1。
- 最低保底 1500 EALOC——少于这个数 Analyst 跑不出有用的 finding。

## 例子

某 Express + Mongoose + lodash 项目：
- 130 个文件，~22k LOC
- T1: 18 文件 / 4500 LOC（routes/、middleware/、services/）
- T2: 60 文件 / 11000 LOC
- T3: 20 文件 / 1500 LOC（models/）
- SKIP: 32 文件（dist/、coverage/）

```
EALOC = 4500 + 5500 + 150 = 10150
agent_budget_files = ceil(10150 / 15000) = 1   (但 clamp 下界 1，OK)
```

漏洞 bucket 命中：rce(P0)、prototype_pollution(P0)、ssrf(P1)、auth_bypass(P0)、idor(P1)、sql_injection(P1=0 跳过)、nosql_injection(P1)、path_traversal(P1)。

权重分配：3+3+2+3+2+0+2+2 = 17。Phase 3 token_budget_total = 10150 × 0.6 = 6090。

| Analyst | weight | budget |
|---|---|---|
| audit-analyst-rce | 3 | 1500 (保底) |
| audit-analyst-prototype-pollution | 3 | 1500 (保底) |
| audit-analyst-auth-bypass | 3 | 1500 (保底) |
| audit-analyst-ssrf | 2 | ~720 → 提到保底 1500 |
| audit-analyst-idor | 2 | ~720 → 提到保底 1500 |
| audit-analyst-nosql-injection | 2 | ~720 → 提到保底 1500 |
| audit-analyst-path-traversal | 2 | ~720 → 提到保底 1500 |

总和超出 6090 → 这就是"过载信号"，Planner 应该考虑在 audit-plan.md 把 P2 的低优先 bucket 砍掉，或建议用户分两轮跑。
