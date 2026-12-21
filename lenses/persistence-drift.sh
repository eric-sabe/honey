#!/usr/bin/env bash
#
# honey lens: persistence-drift — cryptographic drift detector for dev-box
# persistence surfaces + LiteLLM-style executable Python .pth detector.
#
# Watches:
#   - macOS LaunchAgents / LaunchDaemons
#   - Linux systemd user units
#   - User crontab
#   - Shell startup files (~/.zshrc, ~/.zprofile, ~/.zshenv, ~/.bashrc, ~/.bash_profile)
#   - Global git hooks / sshCommand / fsmonitor / credential directives
#   - ~/.ssh/config & ~/.ssh/authorized_keys
#   - Python *.pth / sitecustomize.py / usercustomize.py in pyenv/pipx/uv/Homebrew
#     (immediately flags suspicious executable .pth lines as critical!)
#
# First run seeds $HONEY/state/persistence-drift-snapshot.json cleanly.
# Subsequent runs report any added/modified entry and update the snapshot only
# when HONEY_PERSISTENCE_RESET=1 (or you pin/baseline via honey-baseline.sh).

set -uo pipefail
RUN_DIR="${1:?usage: persistence-drift.sh <RUN_DIR>}"
OUT="$RUN_DIR/lens-persistence-drift.json"
HONEY="${HONEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# shellcheck source=lib/load-config.sh
[ -f "$HONEY/lib/load-config.sh" ] && . "$HONEY/lib/load-config.sh"

emit() {  # STATUS TOTAL BY_SEV FINDINGS NOTE
  jq -n --arg lens "persistence-drift" --arg tv "1" \
    --arg status "$1" --argjson total "$2" --argjson by_sev "$3" \
    --argjson findings "$4" --arg note "$5" \
    '{lens:$lens,tool_version:$tv,status:$status,findings_total:$total,
      findings_by_severity:$by_sev,findings:$findings,note:$note}' >"$OUT"
}

if ! command -v python3 >/dev/null 2>&1; then
  emit "skipped" 0 '{}' '[]' "python3 not found — persistence-drift lens skipped"
  echo "lens persistence-drift: no python3, skipped"; exit 0
fi

STATE_DIR="$HONEY/state"
SNAPSHOT="${HONEY_PERSISTENCE_STATE:-$STATE_DIR/persistence-drift-snapshot.json}"
LIVE_SNAP="$RUN_DIR/persistence-drift-live.json"
mkdir -p "$STATE_DIR"

RES="$(python3 - "$SNAPSHOT" "$LIVE_SNAP" "${HONEY_PERSISTENCE_RESET:-0}" <<'PY'
import glob
import hashlib
import json
import os
import platform
import re
import subprocess
import sys

snapshot_path, live_snap_path, reset_flag = sys.argv[1:4]

def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()[:16]

def sha_file(p):
    try:
        with open(p, "rb") as f:
            return sha_bytes(f.read())
    except Exception:
        return None

def load_json(p):
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None

live = {"entries": {}}
immediate_findings = []

def record_file(kind, path):
    h = sha_file(path)
    if h is not None:
        live["entries"][f"{kind}:{path}"] = {"kind": kind, "path": path, "hash": h}

sysname = platform.system()
if sysname == "Darwin":
    for d in (
        os.path.expanduser("~/Library/LaunchAgents"),
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
    ):
        if os.path.isdir(d):
            for p in sorted(glob.glob(os.path.join(d, "*.plist"))):
                record_file("launchd", p)
elif sysname == "Linux":
    d = os.path.expanduser("~/.config/systemd/user")
    if os.path.isdir(d):
        for pat in ("*.service", "*.timer"):
            for p in sorted(glob.glob(os.path.join(d, pat))):
                record_file("systemd", p)

try:
    r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
    if r.returncode == 0 and r.stdout.strip():
        live["entries"]["cron:user"] = {"kind": "cron", "path": "crontab -l", "hash": sha_bytes(r.stdout.encode("utf-8"))}
except Exception:
    pass

for fn in (".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile"):
    p = os.path.expanduser(f"~/{fn}")
    if os.path.isfile(p):
        record_file("shell-rc", p)

for fn in ("config", "authorized_keys"):
    p = os.path.expanduser(f"~/.ssh/{fn}")
    if os.path.isfile(p):
        record_file("ssh", p)

try:
    r = subprocess.run(
        ["git", "config", "--global", "--get-regexp", r"^(core\.hooksPath|core\.sshCommand|core\.fsmonitor|credential\.)"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode == 0 and r.stdout.strip():
        live["entries"]["git:global-hooks"] = {
            "kind": "git-config",
            "path": os.path.expanduser("~/.gitconfig"),
            "hash": sha_bytes(r.stdout.encode("utf-8")),
        }
except Exception:
    pass

BENIGN_PTH_RE = re.compile(
    r"(__editable__|editable_wheel|_virtualenv|_distutils_hack|matplotlib|nspkg|pkg_resources|sys\.path|site\.addsitedir|importlib\.machinery|pipx|homebrew)"
)
SUSPICIOUS_PTH_RE = re.compile(
    r"(subprocess|urllib|requests|http\.client|socket|base64\.b64decode|exec\(|eval\(|os\.system|os\.popen|curl\b|wget\b|shutil|tempfile)"
)

py_roots = [
    os.path.expanduser("~/.pyenv/versions"),
    os.path.expanduser("~/.local/pipx/venvs"),
    os.path.expanduser("~/.local/share/uv/tools"),
    "/opt/homebrew/lib",
]
pth_files = set()
for root in py_roots:
    if not os.path.isdir(root):
        continue
    for cur, dirs, files in os.walk(root):
        if os.path.basename(cur) in ("site-packages", "dist-packages"):
            dirs[:] = []
            for fn in files:
                if fn.endswith(".pth") or fn in ("sitecustomize.py", "usercustomize.py"):
                    pth_files.add(os.path.join(cur, fn))
        else:
            if cur[len(root):].count(os.sep) >= 5:
                dirs[:] = []

for pf in sorted(pth_files):
    record_file("python-pth", pf)
    if pf.endswith(".pth"):
        try:
            txt = open(pf, "r", encoding="utf-8", errors="ignore").read()
            for lineno, line in enumerate(txt.splitlines(), 1):
                s = line.strip()
                if s.startswith("import ") and SUSPICIOUS_PTH_RE.search(s) and not BENIGN_PTH_RE.search(s):
                    immediate_findings.append({
                        "severity": "critical",
                        "title": f"Suspicious executable Python .pth hook: {os.path.basename(pf)}",
                        "location": f"{pf}:{lineno}",
                        "detail": f"Auto-executes on every Python startup (LiteLLM-style persistence): {s[:120]}",
                        "ref": "python-pth-exec",
                    })
                    break
        except Exception:
            pass

with open(live_snap_path, "w", encoding="utf-8") as f:
    json.dump(live, f, indent=2, sort_keys=True)
    f.write("\n")

total_entries = len(live["entries"])

if reset_flag == "1" or not os.path.isfile(snapshot_path):
    with open(snapshot_path, "w", encoding="utf-8") as f:
        json.dump(live, f, indent=2, sort_keys=True)
        f.write("\n")
    print(json.dumps({"initialized": True, "entries": total_entries, "findings": immediate_findings}))
    sys.exit(0)

prev = (load_json(snapshot_path) or {}).get("entries", {})
findings = list(immediate_findings)

for key, cur in live["entries"].items():
    old = prev.get(key)
    kind = cur["kind"]
    path = cur["path"]
    if old is None:
        findings.append({
            "severity": "high",
            "title": f"New persistence entry ({kind}): {os.path.basename(path)}",
            "location": path,
            "detail": f"Added since snapshot (hash={cur['hash']}). Inspect; if expected, refresh snapshot with HONEY_PERSISTENCE_RESET=1.",
            "ref": f"{kind}-added",
        })
    elif old.get("hash") != cur["hash"]:
        sev = "medium" if kind == "shell-rc" else "high"
        findings.append({
            "severity": sev,
            "title": f"Modified persistence entry ({kind}): {os.path.basename(path)}",
            "location": path,
            "detail": f"Hash changed {old.get('hash')} -> {cur['hash']}. Verify intentional; refresh snapshot with HONEY_PERSISTENCE_RESET=1.",
            "ref": f"{kind}-modified",
        })

# Persist updated snapshot on clean/reviewed drift? Keep snapshot pinned until
# explicitly refreshed (HONEY_PERSISTENCE_RESET=1) so unreviewed tampering never disappears.
print(json.dumps({"initialized": False, "entries": total_entries, "findings": findings}))
PY
)"

if ! printf '%s' "$RES" | jq -e '.findings | type == "array"' >/dev/null 2>&1; then
  emit "scan_error" 0 '{}' '[]' "persistence-drift failed to build snapshot"
  echo "lens persistence-drift: scan_error"; exit 0
fi

INIT="$(printf '%s' "$RES" | jq -r '.initialized')"
ENTRIES="$(printf '%s' "$RES" | jq -r '.entries')"
FINDINGS="$(printf '%s' "$RES" | jq '.findings')"
TOTAL="$(printf '%s' "$FINDINGS" | jq 'length')"
BY_SEV="$(printf '%s' "$FINDINGS" | jq 'group_by(.severity)|map({key:(.[0].severity),value:length})|from_entries')"
[ -z "$BY_SEV" ] && BY_SEV='{}'

if [ "$INIT" = "true" ]; then
  NOTE="initialized snapshot: $ENTRIES persistence entry/entries watched"
else
  NOTE="checked $ENTRIES persistence entry/entries against snapshot"
fi

if [ "$TOTAL" -gt 0 ]; then emit "exposed" "$TOTAL" "$BY_SEV" "$FINDINGS" "$NOTE"
else emit "clean" 0 '{}' '[]' "$NOTE"; fi
echo "lens persistence-drift: $TOTAL finding(s) across $ENTRIES entries -> $OUT"
exit 0
