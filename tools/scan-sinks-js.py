#!/usr/bin/env python3
"""
tools/scan-sinks-js.py PROJECT_ROOT

Layer 1 — pure deterministic ripgrep scan for JS / TS / Node.js security sinks.
Implements the JS variant of article 1 §"Layer 1: 不用 LLM 的全量预扫描" P0-P3 pattern catalog.

Output: writes JSON to .audit/recon/layer1-findings.json with structure:
{
  "produced_at": ISO timestamp,
  "project_root": absolute path,
  "by_file": { "<rel_path>": [match, match, ...] },
  "by_vuln_type": { "rce": [match, ...], ... },
  "summary": { "p0": int, "p1": int, "p2": int, "p3": int }
}

Each match: { file_path, line, snippet, vuln_type, priority, pattern_id, framework }
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Sink pattern catalog (JS / TS / Node.js).
# (pattern_id, regex, vuln_type, priority, framework)
# ---------------------------------------------------------------------------
PATTERNS = [
    # ---- P0: RCE / dynamic code-eval ----
    ("child_process.exec",        r"\bchild_process\b\s*\.\s*(exec|execSync|execFile|execFileSync|spawn|spawnSync)\b|\b(?:cp|childProcess)\s*\.\s*(exec|execSync|execFile|execFileSync|spawn|spawnSync)\b", "rce", "P0", "node-stdlib"),
    ("require.exec",              r"require\(\s*['\"]child_process['\"]\s*\)\s*\.\s*\w+",                                          "rce", "P0", "node-stdlib"),
    # Destructured form: `const { exec } = require('child_process')` then bare `exec(...)`.
    # We can't span lines reliably with ripgrep single-line, so we flag the destructured import itself.
    ("child_process.destructure", r"\{\s*[^}]*\b(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\b[^}]*\}\s*=\s*require\(\s*['\"]child_process['\"]", "rce", "P1", "node-stdlib"),
    ("child_process.import",      r"\bimport\b[^;]*\b(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\b[^;]*from\s+['\"]child_process['\"]", "rce", "P1", "node-stdlib"),
    ("eval.call",                 r"\beval\s*\(",                                                                                  "rce", "P0", "node-stdlib"),
    ("function.ctor",             r"\bnew\s+Function\s*\(|\bFunction\s*\([^)]*\)\s*\(",                                            "rce", "P0", "node-stdlib"),
    ("vm.run",                    r"\bvm\b\s*\.\s*(runInNewContext|runInThisContext|runInContext|compileFunction|createContext)\b", "rce", "P0", "node-stdlib"),
    ("vm2.run",                   r"\b(NodeVM|VM)\s*\.\s*run\b|\bnew\s+(NodeVM|VM)\s*\(",                                          "rce", "P0", "vm2"),
    ("dynamic.require",           r"\brequire\s*\(\s*[`][^`]*\$\{|\brequire\s*\(\s*\w+\s*\+|\brequire\s*\(\s*[a-zA-Z_]\w*\s*\)",   "rce", "P1", "node-stdlib"),
    ("module._compile",           r"\bmodule\b\s*\.\s*_compile\b|\b_compile\s*\(",                                                 "rce", "P0", "node-stdlib"),

    # ---- P0: deserialization (JS) ----
    ("node-serialize.unserialize", r"\b(node-serialize|serialize)\b[^;]*\.\s*unserialize\b|require\s*\(\s*['\"]node-serialize['\"]\s*\)",  "unsafe_deserialize", "P0", "node-serialize"),
    ("funcster.deepDeserialize",   r"\bfuncster\b\s*\.\s*(deepDeserialize|deserialize)\b",                                          "unsafe_deserialize", "P0", "funcster"),
    ("serialize-javascript.eval",  r"require\s*\(\s*['\"]serialize-javascript['\"]\s*\)",                                          "unsafe_deserialize", "P1", "serialize-javascript"),
    ("marshal.load",               r"\bmarshal\b\s*\.\s*load\b",                                                                   "unsafe_deserialize", "P0", "marshal"),

    # ---- P0: prototype pollution ----
    ("lodash.merge",              r"\b(_|lodash)\b\s*\.\s*(merge|mergeWith|defaultsDeep|setWith|set)\b|require\s*\(\s*['\"]lodash\.(merge|set|defaultsDeep)['\"]\s*\)", "prototype_pollution", "P0", "lodash"),
    ("merge-deep",                 r"\bdeepmerge\s*\(|\b(deep-merge|merge-deep|mixin-deep|set-value)\b",                            "prototype_pollution", "P0", "merge-libs"),
    ("object.assign.req",          r"\bObject\s*\.\s*assign\s*\(\s*\{\s*\}\s*,\s*req\.(body|query|params)",                        "prototype_pollution", "P1", "node-stdlib"),
    ("__proto__.write",            r"\[\s*['\"]__proto__['\"]\s*\]\s*=|\.\s*__proto__\s*=|\bObject\.setPrototypeOf\s*\(",          "prototype_pollution", "P1", "node-stdlib"),

    # ---- P0: SSTI ----
    ("ejs.render",                r"\bejs\b\s*\.\s*(render|compile|renderFile)\s*\(",                                              "ssti", "P0", "ejs"),
    ("handlebars.compile",        r"\bHandlebars\b\s*\.\s*(compile|SafeString)\s*\(|\bnoEscape\s*:\s*true\b",                       "ssti", "P0", "handlebars"),
    ("pug.compile",               r"\bpug\b\s*\.\s*(compile|render|renderFile)\s*\(",                                              "ssti", "P0", "pug"),
    ("nunjucks.render",           r"\bnunjucks\b\s*\.\s*(renderString|render)\s*\(|new\s+nunjucks\.Environment",                    "ssti", "P0", "nunjucks"),
    ("mustache.render",           r"\bMustache\b\s*\.\s*render\s*\(",                                                              "ssti", "P0", "mustache"),
    ("dot.template",              r"\bdoT\b\s*\.\s*template\s*\(|\bdot\b\s*\.\s*template\s*\(",                                    "ssti", "P0", "dot"),
    ("marko.compile",             r"\bmarko\b\s*\.\s*(load|compile)\s*\(",                                                         "ssti", "P0", "marko"),
    ("triple-stash",              r"\{\{\{[^}]+\}\}\}",                                                                            "ssti", "P2", "handlebars"),

    # ---- P1: SQL injection ----
    ("mysql.query.concat",        r"\b(connection|conn|pool|db)\b\s*\.\s*query\s*\(\s*[`'\"][^`'\"]*\$\{|\bquery\s*\(\s*[`'\"][^`'\"]*['\"]\s*\+",  "sql_injection", "P1", "mysql"),
    ("knex.raw",                  r"\b(knex|trx)\b\s*\.\s*raw\s*\(",                                                               "sql_injection", "P1", "knex"),
    ("sequelize.query",           r"\bsequelize\b\s*\.\s*query\s*\(|\b(Sequelize|sequelize)\b\s*\.\s*literal\s*\(",                "sql_injection", "P1", "sequelize"),
    ("typeorm.query",             r"\b(connection|getConnection\(\)|manager|entityManager|dataSource)\b\s*\.\s*query\s*\(|\bcreateQueryBuilder\(",   "sql_injection", "P2", "typeorm"),
    ("prisma.queryRawUnsafe",     r"\bprisma\b\s*\.\s*\$(queryRawUnsafe|executeRawUnsafe)\b",                                       "sql_injection", "P0", "prisma"),
    ("pg.query.concat",           r"\b(client|pgClient|pool)\b\s*\.\s*query\s*\(\s*[`'\"][^`'\"]*\$\{",                            "sql_injection", "P1", "pg"),
    ("sqlite.exec",               r"\b(db|database|sqlite)\b\s*\.\s*(exec|run|all|get)\s*\(\s*[`'\"][^`'\"]*\$\{",                  "sql_injection", "P1", "sqlite"),

    # ---- P1: NoSQL injection ----
    ("mongoose.find.body",        r"\b(find|findOne|findById|findOneAndUpdate|updateOne|deleteOne|count)\s*\(\s*req\.(body|query|params)",   "nosql_injection", "P1", "mongoose"),
    ("mongo.where",               r"\$where\s*:|['\"]?\$where['\"]?\s*:",                                                          "nosql_injection", "P1", "mongo"),
    ("mongo.eval",                r"\.runCommand\s*\(\s*\{\s*eval\s*:|\.eval\s*\(",                                                "nosql_injection", "P0", "mongo"),

    # ---- P1: SSRF ----
    ("axios.user-url",            r"\baxios\b\s*\.\s*(get|post|put|delete|patch|head|request)\s*\(|\baxios\s*\(",                  "ssrf", "P1", "axios"),
    ("got.user-url",              r"\bgot\s*\.\s*(get|post|put|delete|stream|extend)\s*\(|\bgot\s*\(",                              "ssrf", "P1", "got"),
    ("fetch.user-url",            r"\b(node-fetch|fetch)\s*\(|\bnodeFetch\s*\(",                                                   "ssrf", "P1", "node-fetch"),
    ("request.user-url",          r"\brequest\s*\(\s*[a-zA-Z_$\{`]|\brequest\s*\.\s*(get|post)\s*\(",                              "ssrf", "P2", "request"),
    ("superagent.user-url",       r"\bsuperagent\b\s*\.\s*(get|post|put|delete)\s*\(",                                              "ssrf", "P2", "superagent"),
    ("needle.user-url",           r"\bneedle\b\s*\.\s*(get|post|put|delete|head)\s*\(",                                            "ssrf", "P2", "needle"),
    ("http.request",              r"\b(http|https)\s*\.\s*(get|request)\s*\(",                                                     "ssrf", "P2", "node-stdlib"),
    ("nest.HttpService",          r"\bHttpService\b\s*[^;]*\.\s*(get|post|put|delete|axiosRef)",                                    "ssrf", "P2", "nestjs"),

    # ---- P1: path traversal ----
    ("fs.readwrite.user-path",    r"\bfs\b\s*\.\s*(readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|createWriteStream|unlink|rm|rmdir)\s*\(", "path_traversal", "P2", "node-stdlib"),
    ("path.join.user-input",      r"\bpath\s*\.\s*join\s*\([^)]*req\.(body|query|params)",                                          "path_traversal", "P1", "node-stdlib"),
    ("res.sendFile",              r"\bres\s*\.\s*sendFile\s*\(|\bres\s*\.\s*download\s*\(",                                        "path_traversal", "P1", "express"),
    ("ctx.attachment",            r"\bctx\s*\.\s*attachment\s*\(",                                                                  "path_traversal", "P2", "koa"),
    ("zip.entry-name",            r"\b(zipEntry|entry|file)\s*\.\s*(name|fileName|path)\b|\b(adm-zip|unzipper|yauzl|extract-zip)\b",  "path_traversal", "P1", "zip-libs"),
    ("tar.extract",               r"\btar\s*\.\s*(x|extract)\s*\(|\btar-stream\b",                                                  "path_traversal", "P1", "tar"),
    ("multer.dest",               r"\bmulter\s*\(\s*\{[^}]*destination\s*:|\bdiskStorage\s*\(",                                     "path_traversal", "P2", "multer"),

    # ---- P1: XSS ----
    ("res.send.unsafe",           r"\bres\s*\.\s*(send|write|end)\s*\(\s*req\.(body|query|params)",                                "xss", "P1", "express"),
    ("res.render.context",        r"\bres\s*\.\s*render\s*\(|\bres\s*\.\s*type\s*\(\s*['\"]html",                                   "xss", "P3", "express"),
    ("dangerouslySetInnerHTML",   r"\bdangerouslySetInnerHTML\b",                                                                   "xss", "P1", "react"),
    ("innerHTML.assign",          r"\.\s*innerHTML\s*=|\.\s*outerHTML\s*=|\bdocument\.write\s*\(",                                  "xss", "P1", "browser"),
    ("v-html",                    r"\bv-html\s*=",                                                                                  "xss", "P1", "vue"),

    # ---- P1: open redirect ----
    ("res.redirect.user",         r"\b(res|ctx)\s*\.\s*redirect\s*\(\s*req\.(body|query|params)|\bres\.redirect\s*\(\s*\d+\s*,\s*req\.",  "open_redirect", "P1", "express"),

    # ---- P0: auth_bypass / JWT / CORS ----
    ("jwt.alg.none",              r"['\"]none['\"]\s*\]?\s*\)|algorithms\s*:\s*\[\s*['\"]none['\"]|alg\s*:\s*['\"]none['\"]",       "auth_bypass", "P0", "jsonwebtoken"),
    ("jwt.decode.no-verify",      r"\bjwt\s*\.\s*decode\s*\(",                                                                      "auth_bypass", "P1", "jsonwebtoken"),
    ("jwt.verify.no-algos",       r"\bjwt\s*\.\s*verify\s*\(",                                                                      "auth_bypass", "P2", "jsonwebtoken"),
    ("cors.wildcard",             r"\bcors\s*\(\s*\{[^}]*origin\s*:\s*['\"\\*]|\bAccess-Control-Allow-Origin['\"]?\s*,\s*['\"\\*]",  "auth_bypass", "P1", "cors"),
    ("cors.true-credentials",     r"\bcredentials\s*:\s*true\b",                                                                    "auth_bypass", "P2", "cors"),
    ("csurf.disable",             r"\bcsrf\s*:\s*false\b|csurf\s*\(\s*\{\s*ignoreMethods",                                          "auth_bypass", "P2", "csurf"),
    ("session.weak",              r"\bsecret\s*:\s*['\"]\w{1,12}['\"]|\bhttpOnly\s*:\s*false\b|\bsecure\s*:\s*false\b",             "auth_bypass", "P2", "session"),

    # ---- P1: ReDoS ----
    ("regexp.user-input",         r"\bnew\s+RegExp\s*\(\s*req\.(body|query|params)|\bnew\s+RegExp\s*\(\s*\w+\s*,\s*['\"][gimsuy]*['\"]",  "regex_dos", "P1", "node-stdlib"),
    ("regex.catastrophic",        r"\(\s*[^)]*\+\s*\)\s*[\\?+\\*]\s*[\\?+\\*]|\(\s*[^)]*\*\s*\)\s*\+",                              "regex_dos", "P3", "node-stdlib"),

    # ---- P0: hardcoded secrets ----
    ("hardcoded.password",        r"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|client[_-]?secret)\s*[:=]\s*['\"][A-Za-z0-9_+/=]{8,}['\"]",  "hardcoded_secret", "P1", "config"),
    ("private.key",               r"-----BEGIN\s+(RSA|DSA|EC|OPENSSH|PRIVATE)\s+PRIVATE\s+KEY-----",                                "hardcoded_secret", "P0", "config"),
    ("aws.accesskey",             r"AKIA[0-9A-Z]{16}",                                                                              "hardcoded_secret", "P0", "aws"),
    ("github.token",              r"\bghp_[A-Za-z0-9]{36}\b|\bgho_[A-Za-z0-9]{36}\b",                                              "hardcoded_secret", "P0", "github"),

    # ---- P3: weak crypto ----
    ("crypto.md5",                r"\bcrypto\s*\.\s*createHash\s*\(\s*['\"]md5['\"]",                                               "weak_crypto", "P3", "node-stdlib"),
    ("crypto.sha1",               r"\bcrypto\s*\.\s*createHash\s*\(\s*['\"]sha1['\"]",                                              "weak_crypto", "P3", "node-stdlib"),
    ("crypto.createCipher",       r"\bcrypto\s*\.\s*createCipher\s*\(",                                                             "weak_crypto", "P2", "node-stdlib"),
    ("bcrypt.low-rounds",         r"\bbcrypt\s*\.\s*hash(Sync)?\s*\([^,]+,\s*[1-7]\b|saltRounds\s*[:=]\s*[1-7]\b",                  "weak_crypto", "P2", "bcrypt"),

    # ---- P1: XXE (rare in JS but exists) ----
    ("libxmljs.parse",            r"\blibxmljs\b\s*\.\s*parseXml\s*\(|noent\s*:\s*true",                                            "xxe", "P1", "libxmljs"),
    ("xml2js.parser",             r"new\s+xml2js\.Parser\s*\(",                                                                     "xxe", "P2", "xml2js"),

    # ---- P2: Misc Express smells (auth control-driven candidates) ----
    ("express.helmet.missing",    r"\bapp\s*\.\s*disable\s*\(\s*['\"]x-powered-by['\"]\s*\)",                                       "auth_bypass", "P3", "express"),
    ("express.no-helmet",         r"require\s*\(\s*['\"]helmet['\"]\s*\)",                                                          "auth_bypass", "P3", "express"),
]

# Excludes mirror tools/phase0-metrics.sh
RG_EXCLUDES = [
    "--glob", "!**/node_modules/**",
    "--glob", "!**/dist/**",
    "--glob", "!**/build/**",
    "--glob", "!**/out/**",
    "--glob", "!**/.next/**",
    "--glob", "!**/.nuxt/**",
    "--glob", "!**/.svelte-kit/**",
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
]

JS_GLOBS = ["-g", "*.js", "-g", "*.ts", "-g", "*.mjs", "-g", "*.cjs", "-g", "*.jsx", "-g", "*.tsx"]
CONFIG_GLOBS = ["-g", "package.json", "-g", "*.env*", "-g", "*.config.[jt]s"]


def find_rg() -> str:
    for cand in (shutil.which("rg"), "/opt/homebrew/bin/rg", "/usr/local/bin/rg", "/usr/bin/rg"):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    sys.exit("ripgrep (rg) is required")


def is_config_pattern(framework: str) -> bool:
    return framework in {"config", "aws", "github"}


def run_rg(rg: str, project_root: str, pattern: str, scope: str) -> list[dict]:
    cmd = [rg, "--no-heading", "--line-number", "--with-filename",
           "--no-config", "--no-ignore-vcs", "--max-columns", "400",
           "-e", pattern]
    if scope == "js":
        cmd += JS_GLOBS
    elif scope == "config":
        cmd += JS_GLOBS + CONFIG_GLOBS
    cmd += RG_EXCLUDES
    cmd += [project_root]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return []
    out = proc.stdout
    matches: list[dict] = []
    for line in out.splitlines():
        parts = line.split(":", 2)
        if len(parts) < 3:
            continue
        path, lineno, snippet = parts
        try:
            lineno_i = int(lineno)
        except ValueError:
            continue
        stripped = snippet.lstrip()
        # Drop pure comment lines (//, /*, *)
        if stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*"):
            continue
        try:
            rel = os.path.relpath(path, project_root)
        except ValueError:
            rel = path
        matches.append({"file_path": rel, "line": lineno_i, "snippet": snippet.strip()})
    return matches


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: scan-sinks-js.py PROJECT_ROOT", file=sys.stderr)
        return 1
    project_root = os.path.abspath(sys.argv[1])
    if not os.path.isdir(project_root):
        print(f"not a directory: {project_root}", file=sys.stderr)
        return 1

    audit_dir = Path(os.environ.get("AUDIT_DIR", ".audit"))
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "recon").mkdir(parents=True, exist_ok=True)

    rg = find_rg()
    by_file: dict[str, list[dict]] = {}
    by_vuln: dict[str, list[dict]] = {}
    summary = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    total = 0

    started = time.time()
    for pattern_id, regex, vuln_type, priority, framework in PATTERNS:
        scope = "config" if is_config_pattern(framework) else "js"
        results = run_rg(rg, project_root, regex, scope)
        for m in results:
            entry = {
                "file_path": m["file_path"],
                "line": m["line"],
                "snippet": m["snippet"][:300],
                "vuln_type": vuln_type,
                "priority": priority,
                "pattern_id": pattern_id,
                "framework": framework,
            }
            by_file.setdefault(m["file_path"], []).append(entry)
            by_vuln.setdefault(vuln_type, []).append(entry)
            summary[priority] = summary.get(priority, 0) + 1
            total += 1

    duration_s = round(time.time() - started, 2)

    output = {
        "produced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project_root": project_root,
        "duration_s": duration_s,
        "pattern_count": len(PATTERNS),
        "match_count": total,
        "summary": {k.lower(): v for k, v in summary.items()},
        "by_file": by_file,
        "by_vuln_type": by_vuln,
    }

    out_path = audit_dir / "recon" / "layer1-findings.json"
    out_path.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[layer1] patterns={len(PATTERNS)} matches={total} "
          f"P0={summary['P0']} P1={summary['P1']} P2={summary['P2']} P3={summary['P3']} "
          f"files={len(by_file)} duration={duration_s}s -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
