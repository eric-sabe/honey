#!/usr/bin/env bash
#
# honey/notify-cycle.sh — scan + baseline-aware native desktop notification
# with optional weekly heartbeat.
#
# Fires a notification ONLY when the effective verdict AFTER `honey.baseline.json`
# and `lib/verdict.sh` is non-clean (exposed / incomplete / scan_error), OR on
# the weekly heartbeat day (default Monday, HONEY_HEARTBEAT_DAY=1) when clean.

set -uo pipefail
HONEY="${HONEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
CYCLE_LOG="$HONEY/cycle.log"

# shellcheck source=lib/load-config.sh
. "$HONEY/lib/load-config.sh"
# shellcheck source=lib/baseline.sh
. "$HONEY/lib/baseline.sh"

export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/go/bin:$HOME/.local/bin:$HOME/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

clog() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] notify: $*" | tee -a "$CYCLE_LOG"; }

notify() {
  local title="$1" msg="$2" sound="${3:-Submarine}"
  if command -v terminal-notifier >/dev/null 2>&1; then
    terminal-notifier -title "$title" -message "$msg" -sound "$sound" >/dev/null 2>&1 || true
  elif command -v osascript >/dev/null 2>&1; then
    local t=${title//\"/\\\"} m=${msg//\"/\\\"}
    osascript -e "display notification \"$m\" with title \"$t\" sound name \"$sound\"" >/dev/null 2>&1 || true
  elif command -v notify-send >/dev/null 2>&1; then
    notify-send "$title" "$msg" >/dev/null 2>&1 || true
  else
    clog "no notifier found (terminal-notifier/osascript/notify-send); message: $title — $msg"
  fi
}

"$HONEY/daily-cycle.sh"
RC=$?

MANIFEST="$HONEY/latest/manifest.json"
if { [ "$RC" -ne 0 ] && [ "$RC" -ne 1 ]; } || [ ! -f "$MANIFEST" ]; then
  notify "🐝 Honey scan FAILED" "No fresh results produced — see $CYCLE_LOG" "Basso"
  clog "cycle failed / no fresh manifest (daily-cycle rc=$RC)"
  exit 1
fi

# Effective verdict AFTER suppression baseline + verdict policy (matches
# daily-cycle.sh and report.sh — prevents alerting on suppressed/below-floor noise).
EFF="$(baseline_effective_overall "$HONEY/latest")"
STATUS="$(printf '%s' "$EFF" | awk '{print $1}')"
COUNTS="$(printf '%s' "$EFF" | cut -d' ' -f2-)"

REPORT="$HONEY/latest/report.txt"
TERM=dumb "$HONEY/report.sh" "$HONEY/latest" >"$REPORT" 2>/dev/null || true
if [ "$STATUS" != "clean" ]; then
  [ -s "$REPORT" ] && { echo "----- report ($STATUS) -----"; cat "$REPORT"; echo "----------------------------"; } >>"$CYCLE_LOG"
fi

case "$STATUS" in
  clean)
    # Optional weekly heartbeat (default Monday = 1) so silence never means a dead scheduler.
    if [ "${HONEY_WEEKLY_HEARTBEAT:-1}" = "1" ]; then
      mkdir -p "$HONEY/state"
      hb_file="$HONEY/state/last-heartbeat"
      today_dow="$(date +%u)"
      today_ymd="$(date +%Y-%m-%d)"
      last_ymd="$(cat "$hb_file" 2>/dev/null || echo "")"
      if [ "$today_dow" = "${HONEY_HEARTBEAT_DAY:-1}" ] && [ "$last_ymd" != "$today_ymd" ]; then
        printf '%s\n' "$today_ymd" >"$hb_file"
        notify "🐝 Honey weekly heartbeat: clean" "0 blocking findings ($COUNTS)" "Pop"
        clog "sent weekly heartbeat ($today_ymd): clean ($COUNTS)"
        exit 0
      fi
    fi
    clog "clean ($COUNTS) — no notification"
    ;;
  exposed)
    notify "🚨 Honey: exposure(s) found" "$COUNTS — see runs/latest/report.txt" "Submarine"
    clog "notified: exposed ($COUNTS) — report at $REPORT"
    ;;
  incomplete)
    notify "⚠️ Honey scan INCOMPLETE" "Partial coverage ($COUNTS) — see runs/latest/report.txt" "Submarine"
    clog "notified: incomplete ($COUNTS)"
    ;;
  scan_error)
    notify "🚨 Honey scan ERROR" "See $CYCLE_LOG and runs/latest/" "Basso"
    clog "notified: scan_error"
    ;;
  *)
    notify "🐝 Honey: status=$STATUS" "See runs/latest/report.txt" "Submarine"
    clog "notified: unknown status=$STATUS"
    ;;
esac

exit "$RC"
