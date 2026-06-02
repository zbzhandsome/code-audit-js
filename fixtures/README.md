# Audit fixtures — known-vulnerable JS/Node.js projects

把已知漏洞的 Node 项目（DVNA、NodeGoat、juice-shop、CVE 复现仓库）放到这个目录下，
用作流水线的回归用例。

> 不在 git 里。`.gitignore` 已 SKIP `audit-projects/*/`。

建议样本:
- DVNA (Damn Vulnerable Node Application) — Express + 多种 sink
- NodeGoat — OWASP Top 10 教学项目
- juice-shop — 现代化 Express，覆盖 prototype pollution 等
- 已知 CVE 复现仓 (lodash 原型污染、ejs SSTI、handlebars CVE-2019-19919)
