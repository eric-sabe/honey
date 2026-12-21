#!/usr/bin/env bash
#
# honey lens: osv-scanner — multi-ecosystem lockfile vulnerability & OpenSSF
# Malicious Packages (MAL-*) scanner via Google/OSV osv-scanner v2, enriched
# with exact-ID CISA KEV matching and git-freshness classification.
#
# Severity rules (aligned with honey's normalized contract & lib/verdict.sh):
#   - OpenSSF MAL-* (malicious package) -> critical ([MALWARE] prefix)
#   - Exact CISA KEV CVE match          -> critical ([CISA KEV] in detail)
#   - Dormant repo (>HONEY_ACTIVE_DAYS) non-MAL/non-KEV -> demoted to low
#   - Active repo CVEs                  -> CVSS bucketed (critical/high/medium/low)

set -uo pipefail
RUN_DIR="${1:?usage: osv-scanner.sh <RUN_DIR>}"
OUT="$RUN_DIR/lens-osv-scanner.json"
HONEY="${HONEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# shellcheck source=lib/load-config.sh
[ -f "$HONEY/lib/load-config.sh" ] && . "$HONEY/lib/load-config.sh"
# shellcheck source=lib/kev.sh
[ -f "$HONEY/lib/kev.sh" ] && . "$HONEY/lib/kev.sh"

DEFAULT_ROOTS="$HOME/git:$HOME/code:$HOME/Developer:$HOME/src"
PROJECT_ROOTS="${HONEY_PROJECT_ROOTS:-$DEFAULT_ROOTS}"

emit() {  # STATUS TOTAL BY_SEV FINDINGS NOTE
  jq -n --arg lens "osv-scanner" --arg tv "${OSV_VERSION:-unknown}" \
    --arg status "$1" --argjson total "$2" --argjson by_sev "$3" \
    --argjson findings "$4" --arg note "$5" \
    '{lens:$lens,tool_version:$tv,status:$status,findings_total:$total,
      findings_by_severity:$by_sev,findings:$findings,note:$note}' >"$OUT"
}

if ! command -v osv-scanner >/dev/null 2>&1; then
  emit "skipped" 0 '{}' '[]' "osv-scanner not installed — install: go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest"
  echo "lens osv-scanner: not installed, skipped"; exit 0
fi

# Refresh to OSV-Scanner v2 @latest (default on; HONEY_UPDATE_LENSES=0 to skip).
if [ "${HONEY_UPDATE_LENSES:-1}" = "1" ] && command -v go >/dev/null 2>&1; then
  go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest >/dev/null 2>&1 \
    && echo "lens osv-scanner: updated to v2 @latest" \
    || echo "lens osv-scanner: update skipped/failed — using existing binary"
fi
OSV_VERSION="$(osv-scanner --version 2>/dev/null | head -1)"

OFFLINE=""; [ "${HONEY_OSV_OFFLINE:-0}" = "1" ] && OFFLINE="--offline-vulnerabilities --download-offline-databases"

roots=()
IFS=':' read -r -a want <<<"$PROJECT_ROOTS"
for r in "${want[@]}"; do [ -d "$r" ] && roots+=("$r"); done
if [ "${#roots[@]}" -eq 0 ]; then
  emit "clean" 0 '{}' '[]' "no project roots found among: $PROJECT_ROOTS"
  echo "lens osv-scanner: no project roots"; exit 0
fi

KEV_INDEX="{}"
if command -v honey_kev_ensure >/dev/null 2>&1; then
  KEV_INDEX="$(honey_kev_ensure "$HONEY")"
fi

work="$RUN_DIR/.osv-scanner"; mkdir -p "$work"
raw="$work/osv.json"; : >"$raw"

SCAN_SUBCMD="scan"
case "$OSV_VERSION" in
  *" 2."*|"2."*) SCAN_SUBCMD="scan source" ;;
esac

# shellcheck disable=SC2086
osv-scanner $SCAN_SUBCMD --format json $OFFLINE -r "${roots[@]}" >"$raw" 2>"$work/errors.log"
if ! jq -e . "$raw" >/dev/null 2>&1; then
  if grep -qi "no package sources found" "$work/errors.log" 2>/dev/null; then
    emit "clean" 0 '{}' '[]' "no lockfiles/manifests found under: ${roots[*]}"
    echo "lens osv-scanner: clean (no package sources)"; exit 0
  fi
  emit "scan_error" 0 '{}' '[]' "osv-scanner produced no valid JSON — see $work/errors.log"
  echo "lens osv-scanner: scan_error (no JSON)"; exit 0
fi

KEEP_STDLIB="${HONEY_OSV_INCLUDE_GO_STDLIB:-0}"
EXCLUDE_RE="${HONEY_OSV_EXCLUDE_PATHS:-/(node_modules|vendor|bower_components|\\.pnpm|testdata|test/fixtures|fixtures|\\.claude/worktrees|worktrees|worktrees-producer|[^/]+-(worktrees|wt)|\\.terraform)/|\\.zip$}"
DEDUPE="${HONEY_OSV_NO_DEDUPE:-0}"
ACTIVE_DAYS="${HONEY_ACTIVE_DAYS:-90}"

FINDINGS="$(python3 - "$raw" "$KEV_INDEX" "$KEEP_STDLIB" "$EXCLUDE_RE" "$DEDUPE" "$ACTIVE_DAYS" <<'PY'
import json
import os
import re
import subprocess
import sys
import time

raw_path, kev_path, keep_stdlib, excl_pat, no_dedupe, active_days_s = sys.argv[1:7]
keep_stdlib = (keep_stdlib == "1")
no_dedupe = (no_dedupe == "1")
active_days = int(active_days_s) if active_days_s.isdigit() else 90
excl_re = re.compile(excl_pat) if excl_pat else None

with open(raw_path, "r", encoding="utf-8") as f:
    data = json.load(f)

kev = {}
if os.path.isfile(kev_path):
    try:
        with open(kev_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, dict):
            kev = loaded
    except Exception:
        kev = {}

now = int(time.time())
max_age = active_days * 86400
fresh_cache = {}

def repo_freshness(path):
    if not path:
        return "none"
    d = path if os.path.isdir(path) else os.path.dirname(path)
    if not os.path.isdir(d):
        return "none"
    if d in fresh_cache:
        return fresh_cache[d]
    try:
        root = subprocess.check_output(
            ["git", "-C", d, "rev-parse", "--show-toplevel"],
            stderr=subprocess.DEVNULL, text=True, timeout=3
        ).strip()
    except Exception:
        fresh_cache[d] = "none"
        return "none"
    if root in fresh_cache:
        fresh_cache[d] = fresh_cache[root]
        return fresh_cache[root]
    try:
        ts = int(subprocess.check_output(
            ["git", "-C", root, "log", "-1", "--format=%ct"],
            stderr=subprocess.DEVNULL, text=True, timeout=3
        ).strip() or "0")
    except Exception:
        ts = 0
    res = "active" if (ts > 0 and (now - ts) <= max_age) else "dormant"
    fresh_cache[root] = res
    fresh_cache[d] = res
    return res

def cvss_sev(val):
    if val is None:
        return "unknown"
    if val >= 9.0:
        return "critical"
    if val >= 7.0:
        return "high"
    if val >= 4.0:
        return "medium"
    return "low"

SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "unknown": 1}
rows = []

for res in (data.get("results") or []):
    src = (res.get("source") or {}).get("path") or ""
    if excl_re and excl_re.search(src):
        continue
    freshness = repo_freshness(src)

    for pkg_entry in (res.get("packages") or []):
        pkg = pkg_entry.get("package") or {}
        name = pkg.get("name") or "?"
        ver = pkg.get("version") or "?"
        eco = pkg.get("ecosystem") or "?"
        if not keep_stdlib and name == "stdlib":
            continue

        vuln_meta = {v["id"]: v for v in (pkg_entry.get("vulnerabilities") or []) if v.get("id")}

        for grp in (pkg_entry.get("groups") or []):
            ids = list(grp.get("ids") or [])
            aliases = list(grp.get("aliases") or [])
            all_ids = []
            for x in ids + aliases:
                if x and x not in all_ids:
                    all_ids.append(x)
            for vid in ids:
                for a in (vuln_meta.get(vid, {}).get("aliases") or []):
                    if a and a not in all_ids:
                        all_ids.append(a)

            raw_cvss = grp.get("max_severity")
            try:
                cvss = float(raw_cvss) if raw_cvss not in (None, "") else None
            except Exception:
                cvss = None

            is_mal = any(x.startswith("MAL-") for x in all_ids)
            kev_hits = [x for x in all_ids if x.startswith("CVE-") and x in kev]
            is_kev = len(kev_hits) > 0

            if is_mal:
                sev = "critical"
                prefix = "[MALWARE] "
            elif is_kev:
                sev = "critical" if freshness != "dormant" else "medium"
                prefix = "[KEV] "
            elif freshness == "dormant":
                sev = "low"
                prefix = ""
            else:
                sev = cvss_sev(cvss)
                prefix = ""

            summary = ""
            for vid in ids:
                if vuln_meta.get(vid, {}).get("summary"):
                    summary = vuln_meta[vid]["summary"]
                    break

            parts = []
            if is_mal:
                parts.append("ACTIVE MALWARE (OpenSSF MAL-* advisory)")
            if is_kev:
                kinfo = kev[kev_hits[0]]
                parts.append(f"CISA KEV ({kev_hits[0]}, ransomware={kinfo.get('ransomware', 'Unknown')})")
            if freshness == "dormant":
                parts.append("dormant repo")
            if cvss is not None:
                parts.append(f"CVSS {cvss}")
            if summary:
                parts.append(summary[:140])
            parts.append("advisories: " + ", ".join(all_ids[:5]))

            dedupe_key = f"{name}@{ver}|{','.join(sorted(ids))}"
            rows.append({
                "severity": sev,
                "title": f"{prefix}{name}@{ver} ({eco}): {', '.join(ids[:3])}",
                "location": src,
                "detail": "; ".join(parts),
                "ref": kev_hits[0] if kev_hits else (ids[0] if ids else ""),
                "_key": dedupe_key,
                "_rank": (SEV_RANK.get(sev, 0), 1 if freshness == "active" else 0, cvss or -1.0),
            })

if not no_dedupe:
    grouped = {}
    for r in rows:
        grouped.setdefault(r["_key"], []).append(r)
    out = []
    for items in grouped.values():
        w = dict(max(items, key=lambda x: x["_rank"]))
        if len(items) > 1:
            w["location"] = f"{w['location']}  (+{len(items) - 1} more path(s))"
        w.pop("_key", None)
        w.pop("_rank", None)
        out.append(w)
else:
    out = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]

json.dump(out, sys.stdout)
PY
)"

if [ -z "$FINDINGS" ] || ! printf '%s' "$FINDINGS" | jq -e 'type == "array"' >/dev/null 2>&1; then
  emit "scan_error" 0 '{}' '[]' "normalization failed — see $work/errors.log"
  echo "lens osv-scanner: scan_error (normalize failed)"; exit 0
fi

TOTAL="$(printf '%s' "$FINDINGS" | jq 'length' 2>/dev/null || echo 0)"
BY_SEV="$(printf '%s' "$FINDINGS" | jq 'group_by(.severity)|map({key:.[0].severity,value:length})|from_entries' 2>/dev/null)"
[ -z "$BY_SEV" ] && BY_SEV='{}'
KEV_CNT="$( [ -f "$KEV_INDEX" ] && jq 'length' "$KEV_INDEX" 2>/dev/null || echo 0 )"
NOTE="scanned ${#roots[@]} project root(s); KEV=$KEV_CNT CVEs; MAL-* elevated"
[ -n "$OFFLINE" ] && NOTE="$NOTE; offline DB"
[ "$KEEP_STDLIB" != "1" ] && NOTE="$NOTE; Go stdlib deferred to govulncheck"
[ -n "$EXCLUDE_RE" ] && NOTE="$NOTE; vendored/worktrees/zips excluded"
[ "$DEDUPE" != "1" ] && NOTE="$NOTE; deduped across paths"

if [ "$TOTAL" -gt 0 ]; then emit "exposed" "$TOTAL" "$BY_SEV" "$FINDINGS" "$NOTE"
else emit "clean" 0 '{}' '[]' "$NOTE"; fi
echo "lens osv-scanner: $TOTAL finding(s) across ${#roots[@]} root(s) -> $OUT"
exit 0
