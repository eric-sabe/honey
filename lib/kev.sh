#!/usr/bin/env bash
# lib/kev.sh — CISA Known Exploited Vulnerabilities (KEV) exact-ID cache.
#
# Downloads CISA's CC0 KEV JSON catalog at most once every 24h into
# $HONEY/state/kev-index.json, keyed strictly by exact CVE-YYYY-NNNN IDs.
# Zero fuzzy matching — used only to enrich exact CVE IDs reported by OSV.
# Non-fatal when offline: keeps existing cached index or falls back to {}.

HONEY_KEV_URL="${HONEY_KEV_URL:-https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json}"

# honey_kev_ensure HONEY_DIR -> prints path to kev-index.json (always valid JSON).
honey_kev_ensure() {
  local honey_dir="$1"
  local state_dir="$honey_dir/state"
  local idx="$state_dir/kev-index.json"
  local raw="$state_dir/kev-raw.json"
  mkdir -p "$state_dir"

  local need_fetch=0
  if [ "${HONEY_KEV_OFFLINE:-0}" != "1" ]; then
    if [ ! -f "$idx" ]; then
      need_fetch=1
    else
      local mtime now age
      mtime="$(python3 -c 'import os,sys; print(int(os.path.getmtime(sys.argv[1])))' "$idx" 2>/dev/null || echo 0)"
      now="$(date +%s)"
      age=$(( now - mtime ))
      [ "$age" -gt 86400 ] && need_fetch=1
    fi
  fi

  if [ "$need_fetch" -eq 1 ] && command -v curl >/dev/null 2>&1; then
    local tmp="$raw.tmp.$$"
    if curl -fsSL --max-time 20 "$HONEY_KEV_URL" -o "$tmp" 2>/dev/null \
       && jq -e '.vulnerabilities | type == "array"' "$tmp" >/dev/null 2>&1; then
      mv "$tmp" "$raw"
      jq '
        (.vulnerabilities // [])
        | map({
            key: .cveID,
            value: {
              dateAdded: (.dateAdded // ""),
              dueDate: (.dueDate // ""),
              ransomware: (.knownRansomwareCampaignUse // "Unknown"),
              name: (.vulnerabilityName // "")
            }
          })
        | from_entries
      ' "$raw" >"$idx.tmp.$$" 2>/dev/null && mv "$idx.tmp.$$" "$idx"
      rm -f "$idx.tmp.$$"
    else
      rm -f "$tmp"
    fi
  fi

  if [ ! -f "$idx" ] || ! jq -e 'type == "object"' "$idx" >/dev/null 2>&1; then
    printf '{}\n' >"$idx"
  fi
  printf '%s\n' "$idx"
}
