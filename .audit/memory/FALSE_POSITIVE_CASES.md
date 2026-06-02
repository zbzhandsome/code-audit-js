# False Positive Cases — flywheel

> Phase 4 Evaluator 把判定为 FP 的样例写到这里。
> 后续 Phase 3 Analyst 会把本文件作为参考输入，避免重蹈覆辙。
> 文件初始为空 — 第一次审计跑完会开始累积。

格式：

```markdown
## <短标题>
- date: <ISO>
- project: <项目根>
- vuln_type: <对应 finding.vulnerability_type>
- file: <相对路径:行号>
- pattern: <通用模式描述>
- why_FP: <Evaluator 的理由，必须具体到具体防御函数/检查项>
- tags: #<vuln_tag> #<framework_tag> #<defense_tag>
```
