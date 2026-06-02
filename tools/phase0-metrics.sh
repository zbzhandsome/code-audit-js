#!/usr/bin/env bash
# tools/phase0-metrics.sh PROJECT_ROOT
#
# Phase 0 — pure deterministic project measurement for JS / TS / Node.js. No LLM.
# Writes .audit/metrics.json conforming to PHASE_GATES.md spec.
#
# Approach: lean on `rg --files` + heuristic counts + package.json lookups.
# Counts JS/TS source + relevant config (package.json, tsconfig, .env).
set -euo pipefail

PROJECT_ROOT="${1:-}"
[[ -z "$PROJECT_ROOT" ]] && { echo "usage: $0 <PROJECT_ROOT>" >&2; exit 1; }
[[ -d "$PROJECT_ROOT" ]] || { echo "not a directory: $PROJECT_ROOT" >&2; exit 1; }

PROJECT_ROOT="$(cd "$PROJECT_ROOT" && pwd)"
AUDIT_DIR="${AUDIT_DIR:-.audit}"
mkdir -p "$AUDIT_DIR"
echo "$PROJECT_ROOT" > "$AUDIT_DIR/.project_root"

# Resolve ripgrep (parent shell may shadow `rg` with a function).
RG="$(command -v rg 2>/dev/null || true)"
if [[ -z "$RG" || ! -x "$RG" ]]; then
  for cand in /opt/homebrew/bin/rg /usr/local/bin/rg /usr/bin/rg; do
    [[ -x "$cand" ]] && { RG="$cand"; break; }
  done
fi
[[ -x "$RG" ]] || { echo "ripgrep (rg) is required" >&2; exit 1; }

# --- Exclude rules — JS/TS specific ---
RG_EXCLUDES=(
  --glob '!**/node_modules/**'
  --glob '!**/dist/**'
  --glob '!**/build/**'
  --glob '!**/out/**'
  --glob '!**/.next/**'
  --glob '!**/.nuxt/**'
  --glob '!**/.svelte-kit/**'
  --glob '!**/coverage/**'
  --glob '!**/.cache/**'
  --glob '!**/.turbo/**'
  --glob '!**/.parcel-cache/**'
  --glob '!**/.idea/**'
  --glob '!**/.vscode/**'
  --glob '!**/vendor/**'
  --glob '!**/__pycache__/**'
  --glob '!**/test/**'
  --glob '!**/tests/**'
  --glob '!**/__tests__/**'
  --glob '!**/spec/**'
  --glob '!**/*.test.[jt]s'
  --glob '!**/*.test.[jt]sx'
  --glob '!**/*.spec.[jt]s'
  --glob '!**/*.spec.[jt]sx'
  --glob '!**/*.d.ts'
  --glob '!**/*.min.js'
  --glob '!**/*.bundle.js'
)

# --- Source files ---
SRC_LIST="$(mktemp)"
CFG_LIST="$(mktemp)"
trap 'rm -f "$SRC_LIST" "$CFG_LIST"' EXIT
"$RG" --files "${RG_EXCLUDES[@]}" \
  -g '*.js' -g '*.ts' -g '*.mjs' -g '*.cjs' -g '*.jsx' -g '*.tsx' \
  "$PROJECT_ROOT" 2>/dev/null > "$SRC_LIST" || true
"$RG" --files "${RG_EXCLUDES[@]}" \
  -g 'package.json' -g 'tsconfig*.json' -g '.env*' \
  -g 'next.config.*' -g 'nuxt.config.*' -g 'webpack.config.*' \
  -g 'vite.config.*' -g 'rollup.config.*' \
  -g 'ecosystem.config.*' -g 'serverless.yml' -g 'serverless.yaml' \
  "$PROJECT_ROOT" 2>/dev/null > "$CFG_LIST" || true

FILE_COUNT=$(wc -l < "$SRC_LIST" | tr -d ' ')
CONFIG_COUNT=$(wc -l < "$CFG_LIST" | tr -d ' ')

# --- LOC ---
LOC=0
if [[ "$FILE_COUNT" -gt 0 ]]; then
  LOC=$(xargs wc -l < "$SRC_LIST" 2>/dev/null | awk 'END{print $1+0}')
fi

# --- Heuristic counts via ripgrep ---
files_with_pattern() {
  local pattern="$1"
  { "$RG" --files-with-matches "${RG_EXCLUDES[@]}" \
       -g '*.js' -g '*.ts' -g '*.mjs' -g '*.cjs' -g '*.jsx' -g '*.tsx' \
       "$pattern" "$PROJECT_ROOT" 2>/dev/null || true; } \
    | wc -l | tr -d ' '
}

# Route / handler files (T1 candidates)
ROUTE_COUNT=$(files_with_pattern '\b(app|router|fastify|server)\b\s*\.\s*(get|post|put|delete|patch|use|all|head|options)\s*\(|@(Controller|Get|Post|Put|Delete|Patch|All)\s*\(|router\.route\s*\(|server\.route\s*\(')
MIDDLEWARE_COUNT=$(files_with_pattern '\bfunction\s*\(\s*req\s*,\s*res\s*,\s*next\s*\)|=>\s*\{[^}]*\bnext\s*\(|\bapp\.use\s*\(')
LISTENER_COUNT=$(files_with_pattern '\b(consumer|subscriber)\s*\.\s*(run|on|consume)|new\s+Kafka\b|amqplib|@MessagePattern|@EventPattern|bullmq|new\s+Queue\b|cron\.schedule|node-cron')
WS_COUNT=$(files_with_pattern '\bsocketio\b|\bSocket\.IO\b|\bnew\s+WebSocketServer\b|\bnew\s+ws\.Server\b|io\s*\.\s*on\s*\(\s*[\047"]connection[\047"]')
SERVICE_COUNT=$(files_with_pattern '\b(class\s+\w+Service|export\s+(default\s+)?(class|function)\s+\w+Service|@Injectable\s*\()')
MODEL_COUNT=$(files_with_pattern '\bmongoose\.Schema\b|\bSchema\s*\(|\bsequelize\.define\b|@Entity\s*\(|@Schema\s*\(|\bprisma\.\w+\.|new\s+Schema\s*\(')

# --- Framework presence detection (cheap signals; Recon will go deeper) ---
detect() { "$RG" --quiet "${RG_EXCLUDES[@]}" "$1" "$PROJECT_ROOT" 2>/dev/null && echo true || echo false; }

# Backend frameworks
HAS_EXPRESS=$(detect '"express"\s*:|require\(\s*[\047"]express[\047"]\s*\)|from\s+[\047"]express[\047"]')
HAS_KOA=$(detect '"koa"\s*:|require\(\s*[\047"]koa[\047"]\s*\)|from\s+[\047"]koa[\047"]')
HAS_FASTIFY=$(detect '"fastify"\s*:|require\(\s*[\047"]fastify[\047"]\s*\)|from\s+[\047"]fastify[\047"]')
HAS_NEST=$(detect '"@nestjs/core"\s*:|@nestjs/common|@Controller\s*\(|@Module\s*\(')
HAS_HAPI=$(detect '"@hapi/hapi"\s*:|require\(\s*[\047"]@hapi/hapi[\047"]')
HAS_NEXT=$(detect '"next"\s*:|next\.config|next/server|app/api/.*route\.[tj]s')
HAS_NUXT=$(detect '"nuxt"\s*:')
HAS_RESTIFY=$(detect '"restify"\s*:|require\(\s*[\047"]restify[\047"]')

# ORMs
HAS_MONGOOSE=$(detect '"mongoose"\s*:|require\(\s*[\047"]mongoose[\047"]\s*\)|from\s+[\047"]mongoose[\047"]')
HAS_SEQUELIZE=$(detect '"sequelize"\s*:|require\(\s*[\047"]sequelize[\047"]\s*\)|from\s+[\047"]sequelize[\047"]')
HAS_TYPEORM=$(detect '"typeorm"\s*:|require\(\s*[\047"]typeorm[\047"]\s*\)|from\s+[\047"]typeorm[\047"]')
HAS_PRISMA=$(detect '"@prisma/client"\s*:|new\s+PrismaClient\s*\(')
HAS_KNEX=$(detect '"knex"\s*:|require\(\s*[\047"]knex[\047"]\s*\)')
HAS_MYSQL=$(detect '"mysql2?"\s*:|require\(\s*[\047"]mysql2?[\047"]\s*\)')
HAS_PG=$(detect '"pg"\s*:|require\(\s*[\047"]pg[\047"]\s*\)|new\s+pg\.Pool')

# Template engines (SSTI candidates)
HAS_EJS=$(detect '"ejs"\s*:|require\(\s*[\047"]ejs[\047"]\s*\)')
HAS_HANDLEBARS=$(detect '"handlebars"\s*:|"express-handlebars"\s*:|require\(\s*[\047"]handlebars[\047"]')
HAS_PUG=$(detect '"pug"\s*:|require\(\s*[\047"]pug[\047"]\s*\)')
HAS_NUNJUCKS=$(detect '"nunjucks"\s*:|require\(\s*[\047"]nunjucks[\047"]')

# Risky libs
HAS_LODASH=$(detect '"lodash"\s*:|"lodash\.merge"\s*:|"lodash\.set"\s*:|require\(\s*[\047"]lodash[\047"]')
HAS_NODE_SERIALIZE=$(detect '"node-serialize"\s*:|require\(\s*[\047"]node-serialize[\047"]')
HAS_FUNCSTER=$(detect '"funcster"\s*:|require\(\s*[\047"]funcster[\047"]')
HAS_SERIALIZE_JS=$(detect '"serialize-javascript"\s*:|require\(\s*[\047"]serialize-javascript[\047"]')
HAS_VM2=$(detect '"vm2"\s*:|require\(\s*[\047"]vm2[\047"]')
HAS_JSONWEBTOKEN=$(detect '"jsonwebtoken"\s*:|require\(\s*[\047"]jsonwebtoken[\047"]')
HAS_AXIOS=$(detect '"axios"\s*:|require\(\s*[\047"]axios[\047"]')
HAS_GOT=$(detect '"got"\s*:|require\(\s*[\047"]got[\047"]')
HAS_NODE_FETCH=$(detect '"node-fetch"\s*:|require\(\s*[\047"]node-fetch[\047"]')

# TypeScript?
HAS_TS=$(detect 'tsconfig\.json|"typescript"\s*:')

# --- Complexity score (heuristic 0-100) ---
python3 - "$LOC" "$FILE_COUNT" "$ROUTE_COUNT" "$MIDDLEWARE_COUNT" "$LISTENER_COUNT" "$WS_COUNT" \
        "$SERVICE_COUNT" "$MODEL_COUNT" "$CONFIG_COUNT" \
        "$HAS_EXPRESS" "$HAS_KOA" "$HAS_FASTIFY" "$HAS_NEST" "$HAS_HAPI" "$HAS_NEXT" "$HAS_NUXT" "$HAS_RESTIFY" \
        "$HAS_MONGOOSE" "$HAS_SEQUELIZE" "$HAS_TYPEORM" "$HAS_PRISMA" "$HAS_KNEX" "$HAS_MYSQL" "$HAS_PG" \
        "$HAS_EJS" "$HAS_HANDLEBARS" "$HAS_PUG" "$HAS_NUNJUCKS" \
        "$HAS_LODASH" "$HAS_NODE_SERIALIZE" "$HAS_FUNCSTER" "$HAS_SERIALIZE_JS" "$HAS_VM2" \
        "$HAS_JSONWEBTOKEN" "$HAS_AXIOS" "$HAS_GOT" "$HAS_NODE_FETCH" "$HAS_TS" \
<<'PY' > "$AUDIT_DIR/metrics.json.tmp"
import json, math, sys
a = sys.argv[1:]
loc, fc, rc, mw, lc, wsc, sc, mc, cfg = (int(x) for x in a[0:9])
flags = a[9:]
keys = [
    "express","koa","fastify","nestjs","hapi","nextjs","nuxt","restify",
    "mongoose","sequelize","typeorm","prisma","knex","mysql","pg",
    "ejs","handlebars","pug","nunjucks",
    "lodash","node_serialize","funcster","serialize_javascript","vm2",
    "jsonwebtoken","axios","got","node_fetch","typescript",
]
fw = {k: (v == "true") for k, v in zip(keys, flags)}

# 0..40 from log-scale LOC
loc_score = 0 if loc <= 0 else max(0, min(40, int(round(20 * math.log10(max(loc, 10) / 1000.0)))))

# 0..30 from breadth: count of risky frameworks/libs present
risky_keys = ["express","koa","fastify","nestjs","hapi","nextjs","mongoose","sequelize","typeorm","prisma","knex","ejs","handlebars","pug","lodash","node_serialize","funcster","vm2","jsonwebtoken"]
breadth_score = sum(1 for k in risky_keys if fw.get(k))
breadth_score = min(30, breadth_score * 2)

# 0..30 from entry density
entry_total = rc + lc + wsc + (mw // 2)  # middlewares are noisier; halve
density = (entry_total / fc) if fc > 0 else 0.0
density_score = min(30, int(round(density * 200)))

score = max(0, min(100, loc_score + breadth_score + density_score))

result = {
    "loc": loc,
    "file_count": fc,
    "config_file_count": cfg,
    "route_count": rc,
    "middleware_count": mw,
    "listener_count": lc,
    "websocket_count": wsc,
    "service_count": sc,
    "model_count": mc,
    "controller_count": rc,  # alias for compat with Java-style gate field naming
    "frameworks": fw,
    "complexity_score": score,
    "complexity_breakdown": {
        "loc_score": loc_score,
        "breadth_score": breadth_score,
        "density_score": density_score,
    },
}
print(json.dumps(result, indent=2, ensure_ascii=False))
PY

mv "$AUDIT_DIR/metrics.json.tmp" "$AUDIT_DIR/metrics.json"

# Echo a one-line human summary so the orchestrator can log it.
python3 - <<PY
import json
m = json.load(open("$AUDIT_DIR/metrics.json"))
fws = ",".join(k for k,v in m["frameworks"].items() if v) or "none-detected"
print(f"[phase0] LOC={m['loc']}  files={m['file_count']}  routes={m['route_count']}  "
      f"middleware={m['middleware_count']}  listeners={m['listener_count']}  ws={m['websocket_count']}  "
      f"models={m['model_count']}  complexity={m['complexity_score']}/100  frameworks={fws}")
PY
