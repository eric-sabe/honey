#!/usr/bin/env bash
# lib/timeout.sh — portable timeout wrapper (returns 124 on timeout).
# Works on macOS (without GNU coreutils timeout) and Linux.

honey_timeout() {
  local secs="$1"; shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$secs" "$@"
    return $?
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$secs" "$@"
    return $?
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c '
import subprocess, sys
secs = float(sys.argv[1])
cmd = sys.argv[2:]
try:
    r = subprocess.run(cmd, timeout=secs)
    sys.exit(r.returncode)
except subprocess.TimeoutExpired:
    sys.exit(124)
' "$secs" "$@"
    return $?
  else
    "$@"
    return $?
  fi
}
