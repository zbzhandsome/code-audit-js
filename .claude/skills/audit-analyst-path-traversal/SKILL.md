---
name: audit-analyst-path-traversal
description: Phase 3 Analyst for path traversal / file disclosure / Zip Slip in JS/Node.js. Investigates sink-targets.json["buckets"]["path_traversal"] — covers fs.readFile/writeFile/createReadStream, res.sendFile, multer destination, adm-zip / unzipper / yauzl / tar (zip-slip). Outputs findings/path_traversal-raw.json.
---

# audit-analyst-path-traversal — Phase 3 Analyst

## Inputs

```bash
jq '.buckets["path_traversal"]' .audit/sink-targets.json
jq '.entry_points[]' .audit/recon/source-map.json
```

## Output — `.audit/findings/path_traversal-raw.json`

Required:
- `vulnerability_type` = `"path_traversal"`
- `cwe_ids` = `["CWE-22"]`  (and `"CWE-23"` for Zip Slip)
- `owasp_ids` = `["A01:2021"]`

## Per-pattern playbook

### `fs.readFile` / `readFileSync` / `createReadStream`

```js
fs.readFileSync(req.params.file);                      // P0 if file is fully user-controlled
fs.readFileSync(`./uploads/${req.params.file}`);       // P0 — `..` escapes the prefix
fs.readFileSync(path.join('./uploads', req.params.file)); // P0 — path.join doesn't sanitize `..`
```

**Defense check (D4)**:
```js
const base = path.resolve('./uploads');
const target = path.resolve(base, req.params.file);
if (!target.startsWith(base + path.sep)) throw new Error('outside base');
fs.readFileSync(target);                               // safe
```

If you see `path.resolve` + `startsWith` check → **safe**, drop unless check is bypassable (e.g. uses `===` instead of `startsWith`).

### `res.sendFile` / `res.download`

```js
res.sendFile(req.params.file);                         // P0
res.sendFile(path.join(__dirname, 'public', req.params.file));  // P0 unless dir resolved
res.sendFile(req.params.file, {root: './public'});     // — Express's root option PROVIDES SOME defense (denies `..` if it escapes root) — usually safe but verify version
```

### Multer destination

```js
const upload = multer({
  dest: 'uploads/',
});
// or:
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, `./uploads/${req.body.userId}`),
  filename: (req, file, cb) => cb(null, file.originalname),  // ✗ uses untrusted originalname
});
```

`file.originalname` is attacker-controlled (`../../../etc/passwd` works in some scenarios).
`destination` callback that pulls from `req.body.userId` is also vuln.

### Zip Slip — adm-zip / unzipper / yauzl / extract-zip / tar

When extracting, attacker can craft an entry whose filename is `../../../etc/passwd` so it lands outside the extract dir.

```js
zip.extractAllTo('/tmp/extract', true);                // adm-zip — vulnerable pre-0.5.10
fs.writeFileSync(path.join(extractDir, entry.name), buf);  // manual loop — vulnerable unless name is sanitized
```

**Defense**: validate `entry.name` doesn't contain `..` AND resolve target path stays under extractDir.

For `tar`: `tar.x({cwd, file})` is safe-ish if `tar` lib version >= 6.x (built-in protection); older versions vulnerable.

## Source tracing

Standard:
- `req.params.*` / `req.query.*` / `req.body.*`
- `req.file.originalname` / `req.files[N].originalname`
- Zip entry names from user-uploaded zips

## Severity matrix

| Sink | Reach | Severity |
|---|---|---|
| Read arbitrary path | Public unauth | **critical** (read /etc/passwd, /proc/self/environ) |
| Write arbitrary path | Public unauth | **critical** (overwrite ~/.ssh/authorized_keys → RCE) |
| Read with path prefix | Public | **high** (still leaks app source / configs in dir) |
| Zip slip on extract | Authed upload | **high** |
| Path traversal in download | Public | **high** |
| Internal-only worker | — | **medium** |

## Suggestion

```js
// BAD
fs.readFileSync(path.join('./files', req.params.name));

// GOOD A — resolve + startsWith check
const root = path.resolve('./files');
const target = path.resolve(root, req.params.name);
if (!target.startsWith(root + path.sep)) return res.status(400).end();
fs.readFileSync(target);

// GOOD B — basename strip
const safe = path.basename(req.params.name);
fs.readFileSync(path.join('./files', safe));

// GOOD C — whitelist
const ALLOWED = new Set(['en.json', 'zh.json']);
if (!ALLOWED.has(req.params.name)) return res.status(404).end();
fs.readFileSync(path.join('./files', req.params.name));
```

## Anti-hallucination

- `path.join` does NOT sanitize `..` — common misconception
- Don't drop a finding because there's a `path.resolve` if you don't see the subsequent `startsWith` check
- `req.file.originalname` is untrusted — multer doesn't sanitize it

## What NOT to do

- ❌ Run path traversal PoC; Phase 5
- ❌ Report `fs.readFile` calls with verifiably constant paths
- ❌ Trust `path.normalize` alone (doesn't dejail; only canonicalizes)
