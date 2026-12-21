#!/usr/bin/env bash
#
# honey lens: zizmor — GitHub Actions workflow supply-chain security auditor
# (https://github.com/zizmorcore/zizmor).
#
# Audits `.github/workflows` across active repositories under HONEY_PROJECT_ROOTS
# in offline static mode (no GitHub API token required).

set -uo pipefail
RUN_DIR="${1:?usage: zizmor.sh <RUN_DIR>}"
OUT="$RUN_DIR/lens-zizmor.json"
HONEY="${HONEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# shellcheck source=lib/load-config.sh
[ -f "$HONEY/lib/load-config.sh" ] && . "$HONEY/lib/load-config.sh"

emit() {  # STATUS TOTAL BY_SEV FINDINGS NOTE
  jq -n --arg lens "zizmor" --arg tv "${ZM_VERSION:-unknown}" \
    --arg status "$1" --argjson total "$2" --argjson by_sev "$3" \
    --argjson findings "$4" --arg note "$5" \
    '{lens:$lens,tool_version:$tv,status:$status,findings_total:$total,
      findings_by_severity:$by_sev,findings:$findings,note:$note}' >"$OUT"
}

if ! command -v zizmor >/dev/null 2>&1; then
  emit "skipped" 0 '{}' '[]' "zizmor not installed — install: brew install zizmor"
  echo "lens zizmor: not installed, skipped"; exit 0
fi

ZM_VERSION="$(zizmor --version 2>/dev/null | head -1)"
DEFAULT_ROOTS="$HOME/git:$HOME/code:$HOME/Developer:$HOME/src"
PROJECT_ROOTS="${HONEY_PROJECT_ROOTS:-$DEFAULT_ROOTS}"
ACTIVE_DAYS="${HONEY_ACTIVE_DAYS:-90}"

RES="$(python3 - "$PROJECT_ROOTS" "$ACTIVE_DAYS" <<'PY'
import json
import os
import subprocess
import sys
import time

proj_roots = [p for p in sys.argv[1].split(":") if p and os.path.isdir(p)]
active_days = int(sys.argv[2]) if sys.argv[2].isdigit() else 90

now = int(time.time())
max_age = active_days * 86400

wf_dirs = []
for root in proj_roots:
    base_depth = root.rstrip(os.sep).count(os.sep)
    for cur, dirs, files in os.walk(root):
        depth = cur.rstrip(os.sep).count(os.sep) - base_depth
        if ".git" in dirs:
            dirs[:] = []
            wfd = os.path.join(cur, ".github", "workflows")
            if os.path.isdir(wfd):
                wf_dirs.append((cur, wfd))
        elif depth >= 3:
            dirs[:] = []
        else:
            dirs[:] = [
                d for d in dirs
                if d not in ("node_modules", "vendor", ".claude", "worktrees", "worktrees-producer")
                and not d.endswith(("-worktrees", "-wt"))
            ]

findings = []
scanned_repos = 0
errors = 0

for repo, wfd in sorted(wf_dirs):
    try:
        ts = int(subprocess.check_output(
            ["git", "-C", repo, "log", "-1", "--format=%ct"],
            stderr=subprocess.DEVNULL, text=True, timeout=3
        ).strip() or "0")
    except Exception:
        ts = 0
    if not (ts > 0 and (now - ts) <= max_age):
        continue

    scanned_repos += 1
    try:
        r = subprocess.run(
            ["zizmor", "--quiet", "--offline", "--format=json", wfd],
            capture_output=True, text=True, timeout=60
        )
    except subprocess.TimeoutExpired:
        errors += 1
        continue
    if not r.stdout.strip():
        if r.returncode != 0:
            errors += 1
        continue
    try:
        items = json.loads(r.stdout)
    except Exception:
        errors += 1
        continue

    for it in (items or []):
        if it.get("ignored"):
            continue
        ident = it.get("ident") or "zizmor"
        desc = it.get("desc") or ident
        det = it.get("determinations") or {}
        sev = str(det.get("severity") or "unknown").lower()
        locs = it.get("locations") or []
        vpath = wfd
        line = 1
        annot = ""
        if locs:
            sym = locs[0].get("symbolic") or {}
            vpath = ((sym.get("key") or {}).get("Local") or {}).get("verbatim_path") or wfd
            annot = sym.get("annotation") or ""
            conc = locs[0].get("concrete") or {}
            row = ((conc.get("location") or {}).get("start_point") or {}).get("row")
            if isinstance(row, int):
                line = row + 1

        detail = desc + (f" — {annot}" if annot else "")
        findings.append({
            "severity": sev,
            "title": f"GHA {ident}: {os.path.basename(vpath)}",
            "location": f"{vpath}:{line}",
            "detail": detail,
            "ref": ident,
        })

# Dedupe per (ident, file)
seen = set()
dedup = []
for f in findings:
    k = (f["ref"], f["location"].rsplit(":", 1)[0])
    if k not in seen:
        seen.add(k)
        dedup.append(f)

print(json.dumps({"scanned": scanned_repos, "errors": errors, "findings": dedup}))
PY
)"

if ! printf '%s' "$RES" | jq -e '.findings | type == "array"' >/dev/null 2>&1; then
  emit "scan_error" 0 '{}' '[]' "zizmor normalizer failed"
  echo "lens zizmor: scan_error"; exit 0
fi

SCANNED="$(printf '%s' "$RES" | jq -r '.scanned')"
ERRORS="$(printf '%s' "$RES" | jq -r '.errors')"
FINDINGS="$(printf '%s' "$RES" | jq '.findings')"
TOTAL="$(printf '%s' "$FINDINGS" | jq 'length')"
BY_SEV="$(printf '%s' "$FINDINGS" | jq 'group_by(.severity)|map({key:(.[0].severity),value:length})|from_entries')"
[ -z "$BY_SEV" ] && BY_SEV='{}'
NOTE="audited .github/workflows in $SCANNED active repo(s) (offline mode)"
[ "$ERRORS" -gt 0 ] && NOTE="$NOTE; $ERRORS error(s)"

if [ "$ERRORS" -gt 0 ] && [ "$TOTAL" -eq 0 ]; then emit "scan_error" 0 '{}' '[]' "$NOTE"
elif [ "$TOTAL" -gt 0 ]; then emit "exposed" "$TOTAL" "$BY_SEV" "$FINDINGS" "$NOTE"
else emit "clean" 0 '{}' '[]' "$NOTE"; fi
echo "lens zizmor: $TOTAL finding(s) across $SCANNED repo(s) -> $OUT"
exit 0
