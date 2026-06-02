# PoC Failure Cases — flywheel

> Phase 5 PoC Runner 跑没跑通的"看似 verified 实则不可达/Mock 不全"案例写在这里。
> 帮助下一轮调优 harness 模板。
> 文件初始为空。

格式：

```markdown
## <短标题>
- date: <ISO>
- finding_id: <16-hex>
- vuln_type:
- file: <相对路径:行号>
- harness_path: .audit/poc/<id>/harness.js
- failure_mode: <pre_existing_defense | mock_incomplete | not_actually_reachable | env_setup_failed | other>
- notes: <具体细节>
```
