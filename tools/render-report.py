#!/usr/bin/env python3
"""
tools/render-report.py — Phase 6: render final markdown + json report from .audit/findings/.

Reads:
  - .audit/metrics.json
  - .audit/audit-plan.md
  - .audit/recon/tier-classification.json
  - .audit/recon/source-map.json
  - .audit/findings/*-confirmed.json    (Critical/High that ran PoC)
  - .audit/findings/*-verified.json     (Medium/Low or fallback when confirmed missing)
  - .audit/.partial-failures.log        (if exists)
  - .audit/.bypassed                    (if exists)

Writes:
  - .audit/audit-report.md
  - .audit/audit-report.json
"""
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

AUDIT_DIR = Path(os.environ.get("AUDIT_DIR", ".audit"))


def load_json(p: Path):
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def load_text(p: Path) -> str:
    if not p.is_file():
        return ""
    try:
        return p.read_text(encoding="utf-8")
    except OSError:
        return ""


def collect_findings() -> list[dict]:
    findings_dir = AUDIT_DIR / "findings"
    if not findings_dir.is_dir():
        return []

    by_id: dict[str, dict] = {}
    # Confirmed (Phase 5 wins) overrides verified
    for path in sorted(findings_dir.glob("*-confirmed.json")):
        data = load_json(path) or []
        for f in data:
            if isinstance(f, dict) and f.get("id"):
                by_id[f["id"]] = f
    for path in sorted(findings_dir.glob("*-verified.json")):
        data = load_json(path) or []
        for f in data:
            if isinstance(f, dict) and f.get("id") and f["id"] not in by_id:
                by_id[f["id"]] = f
    return list(by_id.values())


SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def render_md(report: dict) -> str:
    out = []
    out.append(f"# Audit Report — {report['project_root']}")
    out.append(f"\nGenerated: {report['generated_at']}\n")

    out.append("## Executive Summary\n")
    cnt = report["counts"]
    out.append(f"- **Active findings**: {cnt['active']}")
    out.append(f"  - critical: {cnt['by_severity'].get('critical', 0)}")
    out.append(f"  - high:     {cnt['by_severity'].get('high', 0)}")
    out.append(f"  - medium:   {cnt['by_severity'].get('medium', 0)}")
    out.append(f"  - low:      {cnt['by_severity'].get('low', 0)}")
    out.append(f"- **False positives filtered**: {cnt['false_positive']}")
    out.append(f"- **Needs manual review**: {cnt['needs_manual_review']}")
    out.append(f"- **Confirmed via PoC**: {cnt['confirmed']}")
    if report.get("bypasses"):
        out.append(f"\n> ⚠️ {len(report['bypasses'])} gate bypass(es) recorded — see Limitations.")
    out.append("")

    metrics = report.get("metrics") or {}
    if metrics:
        out.append("## Project Metrics\n")
        out.append(f"- LOC: **{metrics.get('loc')}**, files: {metrics.get('file_count')}")
        out.append(f"- Routes/handlers: {metrics.get('route_count')}, "
                   f"middlewares: {metrics.get('middleware_count')}, "
                   f"listeners: {metrics.get('listener_count')}, "
                   f"WS: {metrics.get('websocket_count')}")
        out.append(f"- Models: {metrics.get('model_count')}, services: {metrics.get('service_count')}")
        fws = ", ".join(k for k, v in (metrics.get("frameworks") or {}).items() if v) or "none-detected"
        out.append(f"- Frameworks: {fws}")
        out.append(f"- Complexity score: **{metrics.get('complexity_score')}/100**\n")

    out.append("## Findings\n")
    findings = sorted(report["findings"],
                      key=lambda f: (SEV_ORDER.get(f.get("severity", "info"), 5), f.get("file_path", "")))
    if not findings:
        out.append("_No findings._\n")
    else:
        for f in findings:
            sev = (f.get("severity") or "info").upper()
            stage = f.get("stage", "?")
            out.append(f"### [{sev}] {f.get('title', '(no title)')}")
            out.append(f"- ID: `{f.get('id')}`  |  Stage: **{stage}**  |  Confidence: {f.get('confidence', 0):.2f}")
            out.append(f"- Type: `{f.get('vulnerability_type')}`  |  Track: `{f.get('track', '?')}`  |  Tier: `{f.get('tier', '?')}`")
            out.append(f"- Location: `{f.get('file_path')}:{f.get('line_start')}`")
            if f.get("framework_context"):
                out.append(f"- Framework context: {f['framework_context']}")
            if f.get("source"):
                out.append(f"- Source: `{f['source']}`")
            if f.get("sink"):
                out.append(f"- Sink: `{f['sink']}`")
            out.append("")
            out.append(f"{f.get('description', '')}\n")
            snip = (f.get("code_snippet") or "").rstrip()
            if snip:
                lang = "ts" if f.get("file_path", "").endswith(("ts", "tsx")) else "js"
                out.append(f"```{lang}")
                out.append(snip)
                out.append("```\n")
            if f.get("data_flow"):
                out.append("**Data flow**:")
                for hop in f["data_flow"]:
                    out.append(f"- `{hop.get('file_path')}:{hop.get('line')}` — {hop.get('snippet', '')[:160]}")
                out.append("")
            if f.get("evaluator_notes"):
                en = f["evaluator_notes"]
                out.append("**Evaluator notes**:")
                if en.get("defenses_present"):
                    out.append(f"- defenses present: {', '.join(en['defenses_present'])}")
                if en.get("defenses_checked"):
                    out.append(f"- defenses checked: {', '.join(en['defenses_checked'])}")
                if en.get("reasoning"):
                    out.append(f"- reasoning: {en['reasoning']}")
                out.append("")
            if f.get("poc"):
                p = f["poc"]
                out.append("**PoC**:")
                out.append(f"- triggered: **{p.get('triggered')}**, exit_code: {p.get('exit_code')}")
                if p.get("harness_path"):
                    out.append(f"- harness: `{p['harness_path']}`")
                if p.get("payloads_tried"):
                    out.append(f"- payloads tried: {len(p['payloads_tried'])}")
                out.append("")
            if f.get("suggestion"):
                out.append(f"**Suggestion**: {f['suggestion']}\n")
            out.append("---\n")

    out.append("## Methodology\n")
    out.append("This audit was produced by the 6-phase JS/Node.js code-audit pipeline:\n")
    out.append("1. Phase 0 — deterministic metrics (no LLM)")
    out.append("2. Phase 1 — Planner: attack-surface map + per-vuln-type analyst budget")
    out.append("3. Phase 2 — Recon: Layer 1 ripgrep sink scan + Tier classification + Boil-the-Lake source tracking")
    out.append("4. Phase 3 — Analysts: per-vulnerability-type sub-agents, dual-track (sink-driven + control-driven)")
    out.append("5. Phase 4 — Evaluator: independent re-trace, FP filtering, JS defense checklist")
    out.append("6. Phase 5 — PoC runner: hardened Docker sandbox (network=none, read-only, cap-drop=ALL)")
    out.append("\nAll three roles (Planner / Analyst / Evaluator) ran in fresh sub-agent contexts to prevent anchoring.\n")

    out.append("## Limitations & Bypasses\n")
    if report.get("bypasses"):
        out.append("The following gate bypasses were recorded during this run:\n")
        for line in report["bypasses"].splitlines():
            out.append(f"- `{line}`")
    else:
        out.append("No gate bypasses recorded.\n")
    if report.get("partial_failures"):
        out.append("\nPartial failures (Phase 3 Analyst gave up after retry):\n")
        for line in report["partial_failures"].splitlines():
            out.append(f"- `{line}`")
    out.append("")

    out.append("## Appendix A — Tier Classification Summary\n")
    tier = report.get("tier_summary") or {}
    if tier:
        out.append(f"- T1 (high-risk entry/Layer1-promoted): {tier.get('t1_count')} files, {tier.get('t1_loc')} LOC")
        out.append(f"- T2 (services/utility/config): {tier.get('t2_count')} files, {tier.get('t2_loc')} LOC")
        out.append(f"- T3 (models/POJO): {tier.get('t3_count')} files, {tier.get('t3_loc')} LOC")
        out.append(f"- SKIP (3rd-party/build): {tier.get('skip_count')} files")
        out.append(f"- EALOC: {tier.get('ealoc')}, agent budget: {tier.get('agent_budget')}\n")

    out.append("## Appendix B — Plan\n")
    out.append("See `.audit/audit-plan.md`.\n")

    return "\n".join(out)


def main() -> int:
    metrics = load_json(AUDIT_DIR / "metrics.json")
    tier = load_json(AUDIT_DIR / "recon" / "tier-classification.json") or {}
    findings = collect_findings()
    bypasses = load_text(AUDIT_DIR / ".bypassed")
    partials = load_text(AUDIT_DIR / ".partial-failures.log")

    project_root = ""
    pr_file = AUDIT_DIR / ".project_root"
    if pr_file.is_file():
        project_root = pr_file.read_text(encoding="utf-8").strip()

    counts = {
        "active": 0, "false_positive": 0, "needs_manual_review": 0, "confirmed": 0,
        "by_severity": {},
    }
    for f in findings:
        stage = f.get("stage")
        sev = (f.get("severity") or "info")
        if stage == "false_positive":
            counts["false_positive"] += 1
        elif stage == "needs_manual_review":
            counts["needs_manual_review"] += 1
        elif stage in ("verified", "confirmed", "raw"):
            counts["active"] += 1
            counts["by_severity"][sev] = counts["by_severity"].get(sev, 0) + 1
        if stage == "confirmed":
            counts["confirmed"] += 1

    report = {
        "project_root": project_root or "(unknown)",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "metrics": metrics,
        "tier_summary": tier.get("summary"),
        "counts": counts,
        "findings": findings,
        "bypasses": bypasses.strip() if bypasses else "",
        "partial_failures": partials.strip() if partials else "",
    }

    md = render_md(report)
    (AUDIT_DIR / "audit-report.md").write_text(md, encoding="utf-8")
    (AUDIT_DIR / "audit-report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[report] active={counts['active']} fp={counts['false_positive']} "
          f"manual={counts['needs_manual_review']} confirmed={counts['confirmed']} "
          f"-> .audit/audit-report.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
