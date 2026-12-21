#!/usr/bin/env bash
#
# honey/daily-cycle.sh — parallel exposure-scan orchestrator.
#
#   1. Runs bumblebee (`run-scan.sh`) and all `lenses/*.sh` in parallel with
#      per-lens timeouts (`HONEY_LENS_TIMEOUT`, default 300s).
#   2. Computes the effective verdict via `lib/baseline.sh` (honoring pinned
#      suppressions in `honey.baseline.json` + `lib/verdict.sh` provenance/floor
#      policy, while escalating crashed/timed-out lenses and MUTATED pins).
#   3. Prunes old runs beyond `HONEY_KEEP_RUNS` (default 30, preserving `latest`).
#
# Exit codes:
#   0 — clean (after baseline + verdict policy)
#   1 — needs attention: effective status is exposed / incomplete / scan_error
#   2 — cycle failure: no fresh manifest (run-scan didn't complete or stale)

set -uo pipefail

HONEY="${HONEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
CYCLE_LOG="$HONEY/cycle.log"

# shellcheck source=lib/load-config.sh
. "$HONEY/lib/load-config.sh"
# shellcheck source=lib/baseline.sh
. "$HONEY/lib/baseline.sh"
# shellcheck source=lib/timeout.sh
. "$HONEY/lib/timeout.sh"

export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/go/bin:$HOME/.local/bin:$HOME/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

clog() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" | tee -a "$CYCLE_LOG"; }

clog "=== cycle start ==="

CYCLE_START="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$HONEY/runs/$CYCLE_START"
mkdir -p "$RUN_DIR"

LENS_TIMEOUT="${HONEY_LENS_TIMEOUT:-300}"
MAX_JOBS="${HONEY_PARALLEL_JOBS:-6}"

# ---- 1. Launch bumblebee + all lenses in parallel --------------------------
HONEY_RUN_TS="$CYCLE_START" HONEY_RUN_DIR="$RUN_DIR" \
  "$HONEY/run-scan.sh" >"$RUN_DIR/.log-bumblebee.log" 2>&1 &
BB_PID=$!

declare -a LENS_NAMES=()
declare -a LENS_PIDS=()

run_one_lens() {
  local lens_path="$1" llog="$2"
  honey_timeout "$LENS_TIMEOUT" "$lens_path" "$RUN_DIR" >"$llog" 2>&1
  return $?
}

if [ -d "$HONEY/lenses" ]; then
  for lens in "$HONEY/lenses"/*.sh; do
    [ -f "$lens" ] || continue
    chmod +x "$lens" 2>/dev/null || true
    lname="$(basename "$lens" .sh)"
    llog="$RUN_DIR/.log-lens-$lname.log"
    while [ "$(jobs -rp | wc -l | tr -d '[:space:]')" -ge "$(( MAX_JOBS + 1 ))" ]; do
      sleep 0.2
    done
    run_one_lens "$lens" "$llog" &
    LENS_NAMES+=("$lname")
    LENS_PIDS+=("$!")
  done
fi

wait "$BB_PID"
SCAN_RC=$?
cat "$RUN_DIR/.log-bumblebee.log" >>"$CYCLE_LOG" 2>/dev/null || true
clog "run-scan.sh exit: $SCAN_RC"

overall_rank() {
  case "$1" in scan_error) echo 4;; exposed) echo 3;; incomplete) echo 2;; clean) echo 1;; *) echo 0;; esac
}

CRASH="clean"
for i in "${!LENS_PIDS[@]}"; do
  lname="${LENS_NAMES[$i]}"
  lpid="${LENS_PIDS[$i]}"
  wait "$lpid"
  lrc=$?
  llog="$RUN_DIR/.log-lens-$lname.log"
  [ -f "$llog" ] && cat "$llog" >>"$CYCLE_LOG" 2>/dev/null || true

  ljson="$RUN_DIR/lens-$lname.json"
  if [ "$lrc" -eq 124 ]; then
    clog "lens $lname: TIMED OUT after ${LENS_TIMEOUT}s — marking incomplete"
    jq -n --arg lens "$lname" --arg note "lens timed out after ${LENS_TIMEOUT}s (raise HONEY_LENS_TIMEOUT)" \
      '{lens:$lens,tool_version:"unknown",status:"incomplete",findings_total:0,findings_by_severity:{},findings:[],note:$note}' >"$ljson"
  elif [ ! -f "$ljson" ] || ! jq -e '.status' "$ljson" >/dev/null 2>&1; then
    clog "lens $lname: CRASHED (rc=$lrc, no valid verdict) — escalating to scan_error"
    CRASH="scan_error"
  else
    lstat="$(jq -r '.status' "$ljson" 2>/dev/null)"
    ltot="$(jq -r '.findings_total' "$ljson" 2>/dev/null)"
    clog "lens $lname: status=$lstat findings=$ltot"
  fi
done

# ---- 2. Freshness guard on bumblebee manifest ------------------------------
MANIFEST="$RUN_DIR/manifest.json"
if [ ! -f "$MANIFEST" ]; then
  clog "ERROR no manifest after scan; aborting cycle (run-scan exit $SCAN_RC)"
  exit 2
fi
RUN_ID="$(jq -r '.run_id // empty' "$MANIFEST" 2>/dev/null)"
if [ -z "$RUN_ID" ] || [ "$RUN_ID" \< "$CYCLE_START" ]; then
  clog "ERROR latest run ($RUN_ID) predates this cycle ($CYCLE_START) — treating as failure"
  exit 2
fi
ln -sfn "$RUN_DIR" "$HONEY/latest"

STATUS="$(jq -r '.status' "$MANIFEST" 2>/dev/null)"
TOTAL="$(jq -r '.findings_total' "$MANIFEST" 2>/dev/null)"
clog "manifest status=$STATUS findings=$TOTAL run_dir=$RUN_DIR"

# ---- 3. Effective verdict AFTER suppression baseline + verdict policy ------
EFF="$(baseline_effective_overall "$RUN_DIR")"
OVERALL="$(printf '%s' "$EFF" | awk '{print $1}')"
SUPPCOUNTS="$(printf '%s' "$EFF" | cut -d' ' -f2-)"
[ "$(overall_rank "$CRASH")" -gt "$(overall_rank "$OVERALL")" ] && OVERALL="$CRASH"

clog "=== cycle end (bumblebee=$STATUS overall=$OVERALL $SUPPCOUNTS) ==="

# ---- 4. Automatic run retention pruning ------------------------------------
KEEP_RUNS="${HONEY_KEEP_RUNS:-30}"
if [ "${KEEP_RUNS:-0}" -gt 0 ] && command -v python3 >/dev/null 2>&1; then
  python3 - "$HONEY/runs" "$RUN_DIR" "$KEEP_RUNS" <<'PY' >/dev/null 2>&1 || true
import os, shutil, sys
runs_dir, keep_dir, keep_n = sys.argv[1], os.path.realpath(sys.argv[2]), max(1, int(sys.argv[3]))
dirs = sorted(
    [os.path.join(runs_dir, d) for d in os.listdir(runs_dir) if os.path.isdir(os.path.join(runs_dir, d))],
    reverse=True
)
for idx, d in enumerate(dirs):
    if idx >= keep_n and os.path.realpath(d) != keep_dir:
        shutil.rmtree(d, ignore_errors=True)
PY
fi

[ "$OVERALL" = "clean" ] && exit 0 || exit 1
