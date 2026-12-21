#!/usr/bin/env bash
#
# honey lens: posture — lightweight workstation hardening advisory.
#
# Checks:
#   - macOS FileVault, SIP, Application Firewall
#   - npm global `ignore-scripts` supply-chain hardening
#   - ~/.ssh private key file permissions

set -uo pipefail
RUN_DIR="${1:?usage: posture.sh <RUN_DIR>}"
OUT="$RUN_DIR/lens-posture.json"
HONEY="${HONEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# shellcheck source=lib/load-config.sh
[ -f "$HONEY/lib/load-config.sh" ] && . "$HONEY/lib/load-config.sh"

emit() {  # STATUS TOTAL BY_SEV FINDINGS NOTE
  jq -n --arg lens "posture" --arg tv "1" \
    --arg status "$1" --argjson total "$2" --argjson by_sev "$3" \
    --argjson findings "$4" --arg note "$5" \
    '{lens:$lens,tool_version:$tv,status:$status,findings_total:$total,
      findings_by_severity:$by_sev,findings:$findings,note:$note}' >"$OUT"
}

findings="[]"
add_item() {  # sev title loc detail ref
  findings="$(printf '%s' "$findings" | jq \
    --arg s "$1" --arg t "$2" --arg l "$3" --arg d "$4" --arg r "$5" \
    '. + [{severity:$s, title:$t, location:$l, detail:$d, ref:$r}]')"
}

OS="$(uname -s)"
if [ "$OS" = "Darwin" ]; then
  if command -v fdesetup >/dev/null 2>&1; then
    fv="$(fdesetup status 2>/dev/null || true)"
    case "$fv" in *"FileVault is Off"*)
      add_item "medium" "macOS FileVault disk encryption is OFF" "System Settings > Privacy & Security" \
        "Enable FileVault to protect local credentials and repos." "macos-filevault-off" ;;
    esac
  fi
  if command -v csrutil >/dev/null 2>&1; then
    sip="$(csrutil status 2>/dev/null || true)"
    case "$sip" in *"disabled"*)
      add_item "medium" "macOS System Integrity Protection (SIP) is disabled" "macOS Recovery" \
        "SIP protects system binaries and LaunchDaemons from tampering." "macos-sip-disabled" ;;
    esac
  fi
  fw_bin="/usr/libexec/ApplicationFirewall/socketfilterfw"
  if [ -x "$fw_bin" ]; then
    fw="$("$fw_bin" --getglobalstate 2>/dev/null || true)"
    case "$fw" in *"disabled"*|*"State = 0"*)
      add_item "low" "macOS Application Firewall is disabled" "System Settings > Network > Firewall" \
        "Enable macOS firewall (or verify a third-party firewall like Little Snitch is active)." "macos-firewall-off" ;;
    esac
  fi
fi

if command -v npm >/dev/null 2>&1; then
  ign="$(npm config get ignore-scripts 2>/dev/null || true)"
  if [ "$ign" != "true" ]; then
    add_item "low" "npm ignore-scripts is not enabled globally" "$HOME/.npmrc" \
      "npm runs postinstall scripts automatically on install. Consider: npm config set ignore-scripts true" "npm-ignore-scripts"
  fi
fi

if [ -d "$HOME/.ssh" ]; then
  while IFS= read -r keyfile; do
    [ -f "$keyfile" ] || continue
    case "$(basename "$keyfile")" in
      *.pub|known_hosts*|config|authorized_keys|*.bak|*.old|.DS_Store) continue ;;
    esac
    first_line="$(head -n 1 "$keyfile" 2>/dev/null || true)"
    case "$first_line" in *"PRIVATE KEY"*) : ;; *) continue ;; esac
    if [ "$OS" = "Darwin" ]; then
      perm="$(stat -f '%Lp' "$keyfile" 2>/dev/null || echo "")"
    else
      perm="$(stat -c '%a' "$keyfile" 2>/dev/null || echo "")"
    fi
    if [ -n "$perm" ] && [ "$perm" != "600" ] && [ "$perm" != "400" ]; then
      add_item "medium" "Overly permissive SSH private key ($perm): $(basename "$keyfile")" "$keyfile" \
        "Run manually: chmod 600 \"$keyfile\"" "ssh-key-perms"
    fi
  done < <(find "$HOME/.ssh" -maxdepth 1 -type f 2>/dev/null)
fi

TOTAL="$(printf '%s' "$findings" | jq 'length')"
BY_SEV="$(printf '%s' "$findings" | jq 'group_by(.severity)|map({key:(.[0].severity),value:length})|from_entries')"
[ -z "$BY_SEV" ] && BY_SEV='{}'
NOTE="workstation posture check ($OS)"

if [ "$TOTAL" -gt 0 ]; then emit "exposed" "$TOTAL" "$BY_SEV" "$findings" "$NOTE"
else emit "clean" 0 '{}' '[]' "$NOTE"; fi
echo "lens posture: $TOTAL advisory/advisories -> $OUT"
exit 0
