#!/usr/bin/env bash
#
# honey lens: cargo-audit — RustSec advisory & yanked/unmaintained crate scanner
# for Cargo.lock files under HONEY_PROJECT_ROOTS.

set -uo pipefail
RUN_DIR="${1:?usage: cargo-audit.sh <RUN_DIR>}"
OUT="$RUN_DIR/lens-cargo-audit.json"
HONEY="${HONEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# shellcheck source=lib/load-config.sh
[ -f "$HONEY/lib/load-config.sh" ] && . "$HONEY/lib/load-config.sh"

emit() {  # STATUS TOTAL BY_SEV FINDINGS NOTE
  printf '%s' "$4" | jq --arg lens "cargo-audit" --arg tv "${CA_VERSION:-unknown}" \
    --arg status "$1" --argjson total "$2" --argjson by_sev "$3" \
    --arg note "$5" \
    '{lens:$lens,tool_version:$tv,status:$status,findings_total:$total,
      findings_by_severity:$by_sev,findings:.,note:$note}' >"$OUT"
}

if ! command -v cargo-audit >/dev/null 2>&1; then
  emit "skipped" 0 '{}' '[]' "cargo-audit not installed — install: brew install cargo-audit"
  echo "lens cargo-audit: not installed, skipped"; exit 0
fi

CA_VERSION="$(cargo-audit --version 2>/dev/null | head -1)"
DEFAULT_ROOTS="$HOME/git:$HOME/code:$HOME/Developer:$HOME/src"
PROJECT_ROOTS="${HONEY_PROJECT_ROOTS:-$DEFAULT_ROOTS}"

locks=()
IFS=':' read -r -a roots <<<"$PROJECT_ROOTS"
for root in "${roots[@]}"; do
  [ -d "$root" ] || continue
  while IFS= read -r lf; do
    locks+=("$lf")
  done < <(find "$root" -maxdepth 6 \
    \( -name target -o -name node_modules -o -name vendor -o -name .git -o -name .pnpm -o -name .claude \) -prune \
    -o -name Cargo.lock -type f -print 2>/dev/null)
done

if [ "${#locks[@]}" -eq 0 ]; then
  emit "clean" 0 '{}' '[]' "no Cargo.lock files found under: $PROJECT_ROOTS"
  echo "lens cargo-audit: no Cargo.lock files"; exit 0
fi

work="$RUN_DIR/.cargo-audit"; mkdir -p "$work"
all="[]"; scanned=0; errors=0; first=1

for lf in "${locks[@]}"; do
  scanned=$((scanned + 1))
  raw="$work/$(echo "$lf" | tr '/ ' '__').json"
  FETCH_FLAG=""; [ "$first" -eq 0 ] && FETCH_FLAG="--no-fetch"
  first=0
  # shellcheck disable=SC2086
  cargo-audit audit $FETCH_FLAG --json -f "$lf" >"$raw" 2>>"$work/errors.log"
  if ! jq -e '.vulnerabilities' "$raw" >/dev/null 2>&1; then
    errors=$((errors + 1)); continue
  fi
  norm="$(jq --arg lf "$lf" '
    [
      ((.vulnerabilities.list // [])[] | {
        severity: "high",
        title: ((.package.name // "?") + "@" + (.package.version // "?") + " (Rust): " + (.advisory.id // "?")),
        location: $lf,
        detail: ((.advisory.title // "RustSec advisory") + (if ((.versions.patched // []) | length) > 0 then "; patched in " + ((.versions.patched // []) | join(", ")) else "" end)),
        ref: (.advisory.id // "")
      }),
      ((.warnings // {}) | to_entries[] | .key as $kind | .value[] | {
        severity: "low",
        title: ((.package.name // "?") + "@" + (.package.version // "?") + " (Rust " + $kind + ")"),
        location: $lf,
        detail: (.advisory.title // ("crate marked " + $kind)),
        ref: (.advisory.id // $kind)
      })
    ]' "$raw" 2>/dev/null)"
  [ -n "$norm" ] && all="$(jq -s 'add' <(printf '%s' "$all") <(printf '%s' "$norm") 2>/dev/null)"
done

TOTAL="$(printf '%s' "$all" | jq 'length' 2>/dev/null || echo 0)"
BY_SEV="$(printf '%s' "$all" | jq 'group_by(.severity)|map({key:(.[0].severity),value:length})|from_entries' 2>/dev/null)"
[ -z "$BY_SEV" ] && BY_SEV='{}'
NOTE="audited $scanned Cargo.lock file(s) against RustSec"
[ "$errors" -gt 0 ] && NOTE="$NOTE; $errors error(s)"

if [ "$errors" -gt 0 ] && [ "$TOTAL" -eq 0 ]; then emit "scan_error" 0 '{}' '[]' "$NOTE"
elif [ "$TOTAL" -gt 0 ]; then emit "exposed" "$TOTAL" "$BY_SEV" "$all" "$NOTE"
else emit "clean" 0 '{}' '[]' "$NOTE"; fi
rm -f "$work"/*.json
[ "$errors" -eq 0 ] && rm -rf "$work"
echo "lens cargo-audit: $TOTAL finding(s) across $scanned lockfile(s) -> $OUT"
exit 0
