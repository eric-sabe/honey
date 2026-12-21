#!/usr/bin/env bash
#
# honey lens: skillspector — scan installed AI agent skills for malicious /
# vulnerable patterns using NVIDIA SkillSpector (https://github.com/NVIDIA/skillspector).
#
# Features:
#   - Multi-agent roots (~/.claude, ~/.agents, ~/.gemini, ~/.codex, ~/.cursor,
#     plus project .claude/skills and .agents/skills).
#   - Content-hash deduplication & persistent cache (`state/skillspector-cache/`)
#     keyed by (skillspector_version, dir_sha256) + parallel scanning.
#   - Schema-drift guard: valid JSON missing top-level `.issues` escalates to
#     `scan_error` (never silent clean).
#   - Filters out non-executable LICENSE*/NOTICE* false positives.

set -uo pipefail
RUN_DIR="${1:?usage: skillspector.sh <RUN_DIR>}"
OUT="$RUN_DIR/lens-skillspector.json"
HONEY="${HONEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# shellcheck source=lib/load-config.sh
[ -f "$HONEY/lib/load-config.sh" ] && . "$HONEY/lib/load-config.sh"

DEFAULT_ROOTS="$HOME/.claude/skills:$HOME/.claude/plugins:$HOME/.claude/scheduled-tasks:$HOME/.config/claude/skills:$HOME/.agents:$HOME/.gemini:$HOME/.codex:$HOME/.cursor"
SKILL_ROOTS="${HONEY_SKILL_ROOTS:-$DEFAULT_ROOTS}"
DEFAULT_PROJ_ROOTS="$HOME/git:$HOME/code:$HOME/Developer:$HOME/src"
PROJECT_ROOTS="${HONEY_PROJECT_ROOTS:-$DEFAULT_PROJ_ROOTS}"
CACHE_DIR="$HONEY/state/skillspector-cache"

emit() {  # emit STATUS TOTAL BY_SEV_JSON FINDINGS_JSON NOTE
  printf '%s' "$4" | jq \
    --arg lens "skillspector" \
    --arg tv "${SS_VERSION:-unknown}" \
    --arg status "$1" --argjson total "$2" \
    --argjson by_sev "$3" --arg note "$5" \
    '{lens:$lens, tool_version:$tv, status:$status, findings_total:$total,
      findings_by_severity:$by_sev, findings:., note:$note}' >"$OUT"
}

if ! command -v skillspector >/dev/null 2>&1; then
  emit "skipped" 0 '{}' '[]' "skillspector not installed — lens skipped. See README (Agent-skill lens)."
  echo "lens skillspector: not installed, skipped"
  exit 0
fi
SS_VERSION="$(skillspector --version 2>/dev/null | head -1)"
LLM_MODE="${HONEY_SKILLSPECTOR_LLM:-0}"
INCLUDE_MKT="${HONEY_SKILLSPECTOR_INCLUDE_MARKETPLACES:-0}"
JOBS="${HONEY_SKILLSPECTOR_JOBS:-4}"

work="$RUN_DIR/.skillspector"
mkdir -p "$work" "$CACHE_DIR"

RES="$(python3 - "$SKILL_ROOTS" "$PROJECT_ROOTS" "$CACHE_DIR" "$work" "$SS_VERSION" "$LLM_MODE" "$INCLUDE_MKT" "$JOBS" <<'PY'
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys

skill_roots = [p for p in sys.argv[1].split(":") if p and os.path.isdir(p)]
proj_roots = [p for p in sys.argv[2].split(":") if p and os.path.isdir(p)]
cache_dir = sys.argv[3]
work_dir = sys.argv[4]
ss_ver = sys.argv[5]
llm_mode = (sys.argv[6] == "1")
include_mkt = (sys.argv[7] == "1")
jobs = max(1, int(sys.argv[8]) if sys.argv[8].isdigit() else 4)

SKIP_DIRS = {
    "node_modules", ".git", "vendor", ".pnpm", ".venv", "venv",
    "cache", "Cache", "CachedData", "worktrees", "worktrees-producer",
    ".tmp", ".trash", "brain", "extensions", "bundled-marketplaces",
    ".system_generated",
}

skills = set()

def walk_skills(roots, max_depth, project_only=False):
    for root in roots:
        base_depth = root.rstrip(os.sep).count(os.sep)
        for cur, dirs, files in os.walk(root):
            depth = cur.rstrip(os.sep).count(os.sep) - base_depth
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.endswith(("-worktrees", "-wt"))]
            if depth >= max_depth:
                dirs[:] = []
            if "SKILL.md" in files:
                if "/builtin/skills/" in cur:
                    continue
                if not include_mkt and "/marketplaces/" in cur:
                    continue
                if project_only and not ("/.claude/skills/" in cur or "/.agents/skills/" in cur):
                    continue
                skills.add(cur)

walk_skills(skill_roots, 7, project_only=False)
walk_skills(proj_roots, 6, project_only=True)

if not skills:
    print(json.dumps({"total_skills": 0, "unique_hashes": 0, "cache_hits": 0, "errors": 0, "schema_drift": 0, "findings": []}))
    sys.exit(0)

def hash_skill_dir(d):
    h = hashlib.sha256()
    for cur, dirs, files in os.walk(d):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for fn in sorted(files):
            fp = os.path.join(cur, fn)
            rel = os.path.relpath(fp, d)
            try:
                if os.path.getsize(fp) > 2 * 1024 * 1024:
                    continue
                with open(fp, "rb") as f:
                    data = f.read()
                h.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(data).digest())
            except Exception:
                continue
    return h.hexdigest()[:20]

ver_key = re.sub(r"[^A-Za-z0-9._-]", "_", ss_ver) + ("_llm" if llm_mode else "_static")
by_hash = {}
for sd in sorted(skills):
    dh = hash_skill_dir(sd)
    by_hash.setdefault(dh, []).append(sd)

cache_hits = 0
to_scan = []
cached_results = {}

for dh, dirs in by_hash.items():
    cf = os.path.join(cache_dir, f"{ver_key}__{dh}.json")
    if os.path.isfile(cf):
        try:
            with open(cf, "r", encoding="utf-8") as f:
                doc = json.load(f)
            if isinstance(doc, dict) and "issues" in doc:
                cached_results[dh] = doc
                cache_hits += 1
                continue
        except Exception:
            pass
    to_scan.append((dh, dirs[0], cf))

errors = 0
schema_drift = 0
err_log = os.path.join(work_dir, "errors.log")

def scan_one(item):
    dh, sample_dir, cf = item
    out_f = os.path.join(work_dir, f"{dh}.json")
    cmd = ["skillspector", "scan", sample_dir, "--format", "json", "--output", out_f]
    if not llm_mode:
        cmd.insert(3, "--no-llm")
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        if not os.path.isfile(out_f):
            return dh, None, "no_json", sample_dir
        with open(out_f, "r", encoding="utf-8") as f:
            doc = json.load(f)
        # Schema guard (PR #10): fail loud if top-level .issues disappears
        if not isinstance(doc, dict) or "issues" not in doc:
            return dh, None, "schema_drift", sample_dir
        with open(cf, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        try:
            os.remove(out_f)
        except OSError:
            pass
        return dh, doc, None, sample_dir
    except Exception as e:
        return dh, None, str(e), sample_dir

if to_scan:
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        for dh, doc, err, sdir in ex.map(scan_one, to_scan):
            if err == "schema_drift":
                schema_drift += 1
                errors += 1
                with open(err_log, "a", encoding="utf-8") as ef:
                    ef.write(f"SCHEMA DRIFT: SkillSpector output for {sdir} has no top-level .issues\n")
            elif err or doc is None:
                errors += 1
                with open(err_log, "a", encoding="utf-8") as ef:
                    ef.write(f"scan error ({err}) for: {sdir}\n")
            else:
                cached_results[dh] = doc

LICENSE_RE = re.compile(r"(^|/)(LICENSE|NOTICE|COPYING)", re.IGNORECASE)
findings = []

for dh, dirs in sorted(by_hash.items()):
    doc = cached_results.get(dh)
    if not isinstance(doc, dict):
        continue
    issues = doc.get("issues") or []
    rep_dir = dirs[0]
    extra = f"  (+{len(dirs) - 1} identical copy/copies)" if len(dirs) > 1 else ""
    for iss in issues:
        if not isinstance(iss, dict):
            continue
        loc_obj = iss.get("location") or {}
        rel_file = loc_obj.get("file") or "SKILL.md"
        if LICENSE_RE.search(rel_file):
            continue
        sev = str(iss.get("severity") or "unknown").lower()
        rule_id = str(iss.get("id") or "")
        pattern = str(iss.get("pattern") or "")
        title = (f"{rule_id} {pattern}".strip()) or str(iss.get("category") or "skillspector")
        start_line = loc_obj.get("start_line")
        loc_str = f"{rep_dir}/{rel_file}" + (f":{start_line}" if start_line else "") + extra
        detail = str(iss.get("explanation") or iss.get("finding") or iss.get("intent") or "")
        ref = str(iss.get("category") or rule_id or "")
        findings.append({
            "severity": sev,
            "title": title,
            "location": loc_str,
            "detail": detail[:260],
            "ref": ref,
        })

print(json.dumps({
    "total_skills": len(skills),
    "unique_hashes": len(by_hash),
    "cache_hits": cache_hits,
    "errors": errors,
    "schema_drift": schema_drift,
    "findings": findings,
}))
PY
)"

if ! printf '%s' "$RES" | jq -e '.findings | type == "array"' >/dev/null 2>&1; then
  emit "scan_error" 0 '{}' '[]' "skillspector normalizer failed"
  echo "lens skillspector: scan_error"; exit 0
fi

TOT_SKILLS="$(printf '%s' "$RES" | jq -r '.total_skills')"
UNIQ="$(printf '%s' "$RES" | jq -r '.unique_hashes')"
HITS="$(printf '%s' "$RES" | jq -r '.cache_hits')"
ERRORS="$(printf '%s' "$RES" | jq -r '.errors')"
SDRIFT="$(printf '%s' "$RES" | jq -r '.schema_drift')"
FINDINGS="$(printf '%s' "$RES" | jq '.findings')"
TOTAL="$(printf '%s' "$FINDINGS" | jq 'length')"
BY_SEV="$(printf '%s' "$FINDINGS" | jq 'group_by(.severity)|map({key:(.[0].severity),value:length})|from_entries')"
[ -z "$BY_SEV" ] && BY_SEV='{}'

NOTE="scanned $TOT_SKILLS skill(s) ($UNIQ unique, $HITS cached; LICENSE* excluded)"
[ "$ERRORS" -gt 0 ] && NOTE="$NOTE; $ERRORS scan error(s) — see $work/errors.log"
[ "$LLM_MODE" = "1" ] && NOTE="$NOTE; LLM stage ON"

if [ "$SDRIFT" -gt 0 ] || { [ "$ERRORS" -gt 0 ] && [ "$TOTAL" -eq 0 ]; }; then
  emit "scan_error" 0 '{}' '[]' "$NOTE"
elif [ "$TOTAL" -gt 0 ]; then
  emit "exposed" "$TOTAL" "$BY_SEV" "$FINDINGS" "$NOTE"
else
  emit "clean" 0 '{}' '[]' "$NOTE"
fi
if [ "$ERRORS" -eq 0 ] && [ "$SDRIFT" -eq 0 ]; then
  rm -rf "$work"
fi
echo "lens skillspector: $TOTAL finding(s) across $TOT_SKILLS skill(s) ($UNIQ unique, $HITS cached) -> $OUT"
exit 0
