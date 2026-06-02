#!/usr/bin/env python3
"""
tools/tier-classifier-js.py PROJECT_ROOT

Classifies every JS/TS source file into T1 / T2 / T3 / SKIP per Rule 0-8 (JS variant).

Reads:
  - PROJECT_ROOT/**/*.{js,ts,mjs,cjs,jsx,tsx}  (file content sampled for pattern match)
  - .audit/recon/layer1-findings.json  (Rule 1 dynamic promotion + Rule 8 review_flag)

Writes:
  - .audit/recon/tier-classification.json  (conforms to schemas/tier-classification.schema.json)

Tier rules (JS):
  Rule 0: 3rd-party / build artifact path  -> SKIP
  Rule 1: file has any P0/P1 layer1 hit    -> T1 (promoted_from = T2 or T3)
  Rule 2: file declares HTTP route, websocket handler, queue listener,
          NestJS @Controller, Next.js API route, GraphQL resolver -> T1
  Rule 3: file imports an ORM model API or contains "@Injectable"  -> T2
  Rule 4: file name matches *Util/*Helper/*Service/*Manager       -> T2
  Rule 5: config files (package.json/.env/tsconfig/*.config.[tj]s) -> T2
  Rule 6: ORM model definition file (mongoose.Schema/sequelize.define/@Entity/Prisma model) -> T3
  Rule 7: fallback                                                -> T2
  Rule 8: T3 + has any P2/P3 layer1 hit                          -> review_flag=true (still T3)
"""
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# --- Rule patterns. Run against the first 8KB of each file. ---
ROUTE_RE = re.compile(
    r"\b(app|router|fastify|server)\b\s*\.\s*(get|post|put|delete|patch|use|all|head|options)\s*\("
    r"|@(Controller|Get|Post|Put|Delete|Patch|All|Sse|Head|Options)\s*\("
    r"|router\.route\s*\("
    r"|server\.route\s*\("
    r"|module\.exports\s*=\s*async\s*function\s*handler\s*\("                              # Next.js API
    r"|export\s+default\s+(async\s+)?function\s+handler\s*\("                              # Next.js API
    r"|export\s+(async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s*\("       # Next.js app router
    r"|@MessagePattern\s*\(|@EventPattern\s*\(|@SubscribeMessage\s*\("                     # NestJS microservices
    r"|@Resolver\s*\(|@Query\s*\(|@Mutation\s*\("                                          # GraphQL (NestJS / type-graphql)
    r"|io\s*\.\s*on\s*\(\s*['\"]connection['\"]"                                            # socket.io
    r"|new\s+WebSocketServer\b|new\s+ws\.Server\b"                                         # ws
    r"|consumer\s*\.\s*run\b|amqp\.connect|channel\.consume\b|cron\.schedule\b|new\s+Queue\b"  # listeners
)
SERVICE_RE = re.compile(r"@Injectable\s*\(|@Service\s*\(|export\s+class\s+\w+(Service|Repository)\b|class\s+\w+(Service|Repository|Dao)\b")
MODEL_RE = re.compile(r"\bmongoose\.Schema\b|\bnew\s+Schema\s*\(|\bsequelize\.define\b|@Entity\s*\(|@Schema\s*\(")
UTILITY_NAME_RE = re.compile(r"(Util|Utils|Helper|Manager|Handler|Service)\.(js|ts|mjs|cjs|jsx|tsx)$")

THIRD_PARTY_HINTS = (
    "/node_modules/",
    "/vendor/", "/third_party/", "/3rdparty/",
    "/dist/", "/build/", "/out/",
    "/.next/", "/.nuxt/", "/.svelte-kit/", "/.output/",
    "/coverage/", "/.cache/", "/.turbo/", "/.parcel-cache/",
    "/_attic/",
)

CONFIG_FILE_NAMES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "tsconfig.json", "tsconfig.base.json", "tsconfig.build.json",
    ".env", ".env.local", ".env.production", ".env.development",
    "next.config.js", "next.config.ts", "next.config.mjs",
    "nuxt.config.js", "nuxt.config.ts",
    "webpack.config.js", "vite.config.js", "vite.config.ts",
    "rollup.config.js", "rollup.config.ts",
    "ecosystem.config.js", "ecosystem.config.cjs",
    "serverless.yml", "serverless.yaml",
    ".eslintrc", ".eslintrc.js", ".eslintrc.json",
    "babel.config.js", "babel.config.json",
    "jest.config.js", "jest.config.ts", "vitest.config.ts",
}


def find_rg() -> str:
    for cand in (shutil.which("rg"), "/opt/homebrew/bin/rg", "/usr/local/bin/rg", "/usr/bin/rg"):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    sys.exit("ripgrep (rg) is required")


def list_source_files(rg: str, project_root: str) -> list[str]:
    cmd = [rg, "--files", "--no-config",
           "--glob", "!**/node_modules/**",
           "--glob", "!**/dist/**",
           "--glob", "!**/build/**",
           "--glob", "!**/out/**",
           "--glob", "!**/.next/**",
           "--glob", "!**/.nuxt/**",
           "--glob", "!**/.svelte-kit/**",
           "--glob", "!**/.output/**",
           "--glob", "!**/coverage/**",
           "--glob", "!**/.cache/**",
           "--glob", "!**/.turbo/**",
           "--glob", "!**/.parcel-cache/**",
           "--glob", "!**/.idea/**",
           "--glob", "!**/.vscode/**",
           "--glob", "!**/vendor/**",
           "--glob", "!**/test/**",
           "--glob", "!**/tests/**",
           "--glob", "!**/__tests__/**",
           "--glob", "!**/spec/**",
           "--glob", "!**/*.test.[jt]s",
           "--glob", "!**/*.test.[jt]sx",
           "--glob", "!**/*.spec.[jt]s",
           "--glob", "!**/*.spec.[jt]sx",
           "--glob", "!**/*.d.ts",
           "--glob", "!**/*.min.js",
           "--glob", "!**/*.bundle.js",
           "-g", "*.js", "-g", "*.ts", "-g", "*.mjs", "-g", "*.cjs", "-g", "*.jsx", "-g", "*.tsx",
           project_root]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return []
    return [p for p in proc.stdout.splitlines() if p]


def list_config_files(rg: str, project_root: str) -> list[str]:
    cmd = [rg, "--files", "--no-config",
           "--glob", "!**/node_modules/**",
           "--glob", "!**/dist/**",
           "--glob", "!**/build/**",
           "--glob", "!**/out/**",
           "--glob", "!**/.next/**",
           "--glob", "!**/test/**",
           "-g", "package.json",
           "-g", "tsconfig*.json",
           "-g", "*.env*",
           "-g", "*.config.[jt]s",
           "-g", "*.config.mjs",
           "-g", "*.config.cjs",
           "-g", "serverless.yml",
           "-g", "serverless.yaml",
           "-g", "ecosystem.config.*",
           project_root]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return []
    return [p for p in proc.stdout.splitlines() if p]


def read_head(path: str, max_bytes: int = 8192) -> str:
    try:
        with open(path, "rb") as f:
            raw = f.read(max_bytes)
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def count_loc(path: str) -> int:
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def detect_frameworks(content: str) -> list[str]:
    found = set()
    if "express" in content:
        found.add("express")
    if "@nestjs/" in content or "@Controller" in content or "@Module" in content:
        found.add("nestjs")
    if "from 'koa'" in content or 'from "koa"' in content or "require('koa')" in content or "require(\"koa\")" in content:
        found.add("koa")
    if "fastify" in content:
        found.add("fastify")
    if "@hapi/hapi" in content or "Hapi.server" in content:
        found.add("hapi")
    if "next/server" in content or "next.config" in content:
        found.add("nextjs")
    if "mongoose" in content:
        found.add("mongoose")
    if "sequelize" in content or "Sequelize" in content:
        found.add("sequelize")
    if "typeorm" in content or "@Entity" in content:
        found.add("typeorm")
    if "@prisma/client" in content or "PrismaClient" in content:
        found.add("prisma")
    if "knex" in content:
        found.add("knex")
    if "graphql" in content or "@Resolver" in content:
        found.add("graphql")
    return sorted(found)


def is_third_party(path: str) -> bool:
    return any(h in path for h in THIRD_PARTY_HINTS)


def classify_one(rel_path: str,
                 abs_path: str,
                 layer1_for_file: list[dict]) -> dict:
    if is_third_party(abs_path):
        return {
            "path": rel_path, "tier": "SKIP", "loc": 0,
            "rule_matched": "Rule0: third-party / build path",
            "frameworks": [],
            "review_flag": False,
        }

    content = read_head(abs_path)
    loc = count_loc(abs_path)
    frameworks = detect_frameworks(content)

    p0_p1 = [h for h in layer1_for_file if h.get("priority") in ("P0", "P1")]
    p2_p3 = [h for h in layer1_for_file if h.get("priority") in ("P2", "P3")]

    is_route = bool(ROUTE_RE.search(content))
    if is_route:
        return {
            "path": rel_path, "tier": "T1", "loc": loc,
            "rule_matched": "Rule2: route/handler/listener entry",
            "frameworks": frameworks, "review_flag": False,
        }

    is_model = bool(MODEL_RE.search(content))

    if p0_p1:
        promoted_from = "T3" if is_model else "T2"
        return {
            "path": rel_path, "tier": "T1", "loc": loc,
            "rule_matched": f"Rule1: P0/P1 layer1 hit in {promoted_from}",
            "promoted_from": promoted_from,
            "frameworks": frameworks, "review_flag": False,
        }

    if SERVICE_RE.search(content):
        return {
            "path": rel_path, "tier": "T2", "loc": loc,
            "rule_matched": "Rule3: service/repository/@Injectable",
            "frameworks": frameworks, "review_flag": False,
        }

    if UTILITY_NAME_RE.search(rel_path):
        return {
            "path": rel_path, "tier": "T2", "loc": loc,
            "rule_matched": "Rule4: utility class name",
            "frameworks": frameworks, "review_flag": False,
        }

    if is_model:
        return {
            "path": rel_path, "tier": "T3", "loc": loc,
            "rule_matched": "Rule6: ORM model definition",
            "frameworks": frameworks,
            "review_flag": bool(p2_p3),
        }

    return {
        "path": rel_path, "tier": "T2", "loc": loc,
        "rule_matched": "Rule7: unmatched fallback",
        "frameworks": frameworks, "review_flag": False,
    }


def classify_config(rel_path: str, abs_path: str) -> dict:
    loc = count_loc(abs_path)
    name = os.path.basename(rel_path)
    rule = "Rule5: config file"
    if name == "package.json":
        rule = "Rule5: package.json"
    elif name.startswith(".env"):
        rule = "Rule5: env file"
    elif name.startswith("tsconfig"):
        rule = "Rule5: tsconfig"
    elif "config" in name:
        rule = "Rule5: build/runtime config"
    return {
        "path": rel_path, "tier": "T2", "loc": loc,
        "rule_matched": rule, "frameworks": [], "review_flag": False,
    }


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: tier-classifier-js.py PROJECT_ROOT", file=sys.stderr)
        return 1
    project_root = os.path.abspath(sys.argv[1])
    if not os.path.isdir(project_root):
        print(f"not a directory: {project_root}", file=sys.stderr)
        return 1

    audit_dir = Path(os.environ.get("AUDIT_DIR", ".audit"))
    recon_dir = audit_dir / "recon"
    recon_dir.mkdir(parents=True, exist_ok=True)

    layer1_path = recon_dir / "layer1-findings.json"
    layer1_by_file: dict[str, list[dict]] = {}
    if layer1_path.is_file():
        try:
            data = json.loads(layer1_path.read_text(encoding="utf-8"))
            layer1_by_file = data.get("by_file", {}) or {}
        except (OSError, json.JSONDecodeError):
            layer1_by_file = {}

    rg = find_rg()
    src_files = list_source_files(rg, project_root)
    cfg_files = list_config_files(rg, project_root)

    files_out: list[dict] = []
    summary = {"T1": 0, "T2": 0, "T3": 0, "SKIP": 0}
    loc_per_tier = {"T1": 0, "T2": 0, "T3": 0}

    for abs_path in src_files:
        try:
            rel = os.path.relpath(abs_path, project_root)
        except ValueError:
            rel = abs_path
        layer1_for_file = layer1_by_file.get(rel, [])
        entry = classify_one(rel, abs_path, layer1_for_file)
        files_out.append(entry)
        summary[entry["tier"]] = summary.get(entry["tier"], 0) + 1
        if entry["tier"] in loc_per_tier:
            loc_per_tier[entry["tier"]] += entry["loc"]

    for abs_path in cfg_files:
        try:
            rel = os.path.relpath(abs_path, project_root)
        except ValueError:
            rel = abs_path
        if is_third_party(abs_path):
            continue
        entry = classify_config(rel, abs_path)
        files_out.append(entry)
        summary["T2"] += 1
        loc_per_tier["T2"] += entry["loc"]

    ealoc = int(round(loc_per_tier["T1"] * 1.0 + loc_per_tier["T2"] * 0.5 + loc_per_tier["T3"] * 0.1))
    agent_budget = max(1, min(8, -(-ealoc // 15000) if ealoc > 0 else 1))

    output = {
        "project_root": project_root,
        "produced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files_out,
        "summary": {
            "t1_count": summary["T1"],
            "t2_count": summary["T2"],
            "t3_count": summary["T3"],
            "skip_count": summary["SKIP"],
            "t1_loc": loc_per_tier["T1"],
            "t2_loc": loc_per_tier["T2"],
            "t3_loc": loc_per_tier["T3"],
            "ealoc": ealoc,
            "agent_budget": agent_budget,
        },
    }

    out_path = recon_dir / "tier-classification.json"
    out_path.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[tier] T1={summary['T1']} T2={summary['T2']} T3={summary['T3']} "
          f"SKIP={summary['SKIP']}  EALOC={ealoc}  budget={agent_budget} -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
