#!/usr/bin/env bash
#
# honey lens: gitleaks — secret & credential leak scanner for shell dotfiles
# and recent commits of active project repositories.
#
# Scans (read-only):
#   - Shell dotfiles by default (~/.zshrc, ~/.zprofile, ~/.zshenv, ~/.bashrc,
#     ~/.bash_profile, ~/.profile) — disable via HONEY_GITLEAKS_DOTFILES=0.
#   - Recent commits (last 30) of active repos under HONEY_PROJECT_ROOTS via
#     `gitleaks git` (never walks node_modules; respects repo .gitleaks.toml).
#
# ZERO-SECRET-LEAK GUARANTEE: raw matched secrets are redacted (`--redact=100`)
# and intermediate gitleaks JSON files are immediately deleted.

set -uo pipefail
RUN_DIR="${1:?usage: gitleaks.sh <RUN_DIR>}"
OUT="$RUN_DIR/lens-gitleaks.json"
HONEY="${HONEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# shellcheck source=lib/load-config.sh
[ -f "$HONEY/lib/load-config.sh" ] && . "$HONEY/lib/load-config.sh"

emit() {  # STATUS TOTAL BY_SEV FINDINGS NOTE
  printf '%s' "$4" | jq --arg lens "gitleaks" --arg tv "${GL_VERSION:-unknown}" \
    --arg status "$1" --argjson total "$2" --argjson by_sev "$3" \
    --arg note "$5" \
    '{lens:$lens,tool_version:$tv,status:$status,findings_total:$total,
      findings_by_severity:$by_sev,findings:.,note:$note}' >"$OUT"
}

if ! command -v gitleaks >/dev/null 2>&1; then
  emit "skipped" 0 '{}' '[]' "gitleaks not installed — install: brew install gitleaks"
  echo "lens gitleaks: not installed, skipped"; exit 0
fi

GL_VERSION="$(gitleaks version 2>/dev/null | head -1)"
DEFAULT_ROOTS="$HOME/git:$HOME/code:$HOME/Developer:$HOME/src"
PROJECT_ROOTS="${HONEY_PROJECT_ROOTS:-$DEFAULT_ROOTS}"
SCAN_DOTFILES="${HONEY_GITLEAKS_DOTFILES:-1}"
ACTIVE_DAYS="${HONEY_ACTIVE_DAYS:-90}"

work="$RUN_DIR/.gitleaks"; mkdir -p "$work"

RES="$(python3 - "$PROJECT_ROOTS" "$SCAN_DOTFILES" "$ACTIVE_DAYS" "$work" <<'PY'
import hashlib
import json
import os
import subprocess
import sys
import time

proj_roots = [p for p in sys.argv[1].split(":") if p and os.path.isdir(p)]
scan_dotfiles = (sys.argv[2] == "1")
active_days = int(sys.argv[3]) if sys.argv[3].isdigit() else 90
work_dir = sys.argv[4]

now = int(time.time())
max_age = active_days * 86400

def run_gitleaks(target, report_file, mode="dir", extra_args=None):
    if mode == "git":
        cmd = [
            "gitleaks", "git", "--no-banner", "--redact=100",
            "--log-opts=-n 30",
            "--report-format", "json", "--report-path", report_file,
        ]
    else:
        cmd = [
            "gitleaks", "dir", "--no-banner", "--redact=100",
            "--report-format", "json", "--report-path", report_file,
        ]
    if extra_args:
        cmd.extend(extra_args)
    cmd.append(target)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    except subprocess.TimeoutExpired:
        return None, f"timed out scanning {target}"
    if r.returncode not in (0, 1):
        return None, r.stderr.strip()[:200]
    if not os.path.isfile(report_file):
        return [], None
    try:
        with open(report_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        os.remove(report_file)
        return (data if isinstance(data, list) else []), None
    except Exception as e:
        return None, str(e)

findings = []
errors = 0
scanned_targets = 0

def ingest(items, target_label, is_dotfile=False):
    for it in items:
        rule = it.get("RuleID") or "secret"
        desc = it.get("Description") or rule
        fpath = it.get("File") or target_label
        norm_p = fpath.replace("\\", "/")
        base = os.path.basename(norm_p)
        if any(seg in norm_p for seg in (
            "/node_modules/", "/vendor/", "/.pnpm/", "/.claude/worktrees/",
            "/__fixtures__/", "/fixtures/", "/testdata/", "/.terraform/",
            "/__tests__/", "/test/", "/tests/",
            "pnpm-lock.yaml", "package-lock.json", ".example", ".sample",
        )) or base.endswith((".lock", ".test.ts", ".test.js", ".test.tsx", ".spec.ts", ".spec.js")):
            continue
        if not is_dotfile and (base == ".env" or base.startswith(".env.")):
            continue
        line = it.get("StartLine") or 1
        loc = f"{fpath}:{line}" if os.path.isabs(fpath) else f"{target_label}/{fpath}:{line}"
        findings.append({
            "severity": "high" if is_dotfile else "medium",
            "title": f"Hardcoded secret ({rule}) in {base}",
            "location": loc,
            "detail": f"{desc}; value redacted. Move to a secrets manager / keychain or rotate.",
            "ref": rule,
        })

if scan_dotfiles:
    for fn in (".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile"):
        p = os.path.expanduser(f"~/{fn}")
        if not os.path.isfile(p):
            continue
        scanned_targets += 1
        rpt = os.path.join(work_dir, f"dot-{fn.lstrip('.')}.json")
        items, err = run_gitleaks(p, rpt, mode="dir")
        if err:
            errors += 1
        elif items:
            ingest(items, p, is_dotfile=True)

repos = []
for root in proj_roots:
    base_depth = root.rstrip(os.sep).count(os.sep)
    for cur, dirs, files in os.walk(root):
        depth = cur.rstrip(os.sep).count(os.sep) - base_depth
        if ".git" in dirs:
            dirs[:] = []
            if os.path.basename(cur) == "bumblebee":
                continue
            repos.append(cur)
        elif depth >= 3:
            dirs[:] = []
        else:
            dirs[:] = [
                d for d in dirs
                if d not in ("node_modules", "vendor", ".claude", "worktrees", "worktrees-producer")
                and not d.endswith(("-worktrees", "-wt"))
            ]

for repo in sorted(repos):
    try:
        ts = int(subprocess.check_output(
            ["git", "-C", repo, "log", "-1", "--format=%ct"],
            stderr=subprocess.DEVNULL, text=True, timeout=3
        ).strip() or "0")
    except Exception:
        ts = 0
    if not (ts > 0 and (now - ts) <= max_age):
        continue
    scanned_targets += 1
    rpt = os.path.join(work_dir, f"repo-{hashlib.sha256(repo.encode()).hexdigest()[:10]}.json")
    cfg = os.path.join(repo, ".gitleaks.toml")
    extra = ["--config", cfg] if os.path.isfile(cfg) else []
    items, err = run_gitleaks(repo, rpt, mode="git", extra_args=extra)
    if err:
        errors += 1
    elif items:
        ingest(items, repo, is_dotfile=False)

# Dedupe by (ref, location)
seen = set()
dedup = []
for f in findings:
    k = (f["ref"], f["location"])
    if k not in seen:
        seen.add(k)
        dedup.append(f)

print(json.dumps({"scanned": scanned_targets, "errors": errors, "findings": dedup}))
PY
)"

if ! printf '%s' "$RES" | jq -e '.findings | type == "array"' >/dev/null 2>&1; then
  emit "scan_error" 0 '{}' '[]' "gitleaks normalizer failed"
  echo "lens gitleaks: scan_error"; exit 0
fi

SCANNED="$(printf '%s' "$RES" | jq -r '.scanned')"
ERRORS="$(printf '%s' "$RES" | jq -r '.errors')"
FINDINGS="$(printf '%s' "$RES" | jq '.findings')"
TOTAL="$(printf '%s' "$FINDINGS" | jq 'length')"
BY_SEV="$(printf '%s' "$FINDINGS" | jq 'group_by(.severity)|map({key:(.[0].severity),value:length})|from_entries')"
[ -z "$BY_SEV" ] && BY_SEV='{}'
NOTE="scanned $SCANNED target(s) (dotfiles=$SCAN_DOTFILES + active repos; raw secrets redacted)"
[ "$ERRORS" -gt 0 ] && NOTE="$NOTE; $ERRORS scan error(s)"

if [ "$ERRORS" -gt 0 ] && [ "$TOTAL" -eq 0 ]; then emit "scan_error" 0 '{}' '[]' "$NOTE"
elif [ "$TOTAL" -gt 0 ]; then emit "exposed" "$TOTAL" "$BY_SEV" "$FINDINGS" "$NOTE"
else emit "clean" 0 '{}' '[]' "$NOTE"; fi
rm -f "$work"/*.json
[ "$ERRORS" -eq 0 ] && rm -rf "$work"
echo "lens gitleaks: $TOTAL finding(s) across $SCANNED target(s) -> $OUT"
exit 0
