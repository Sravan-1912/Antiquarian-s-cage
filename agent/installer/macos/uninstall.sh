#!/usr/bin/env bash
# Stop, unenrol and remove the Cage agent (macOS). Run as root.
#   sudo ./installer/macos/uninstall.sh [--purge]
# --purge also deletes the data directory (the device key and config).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
PURGE=""; [[ "${1:-}" == "--purge" ]] && PURGE=1

PLIST="/Library/LaunchDaemons/com.antiquarianscage.agent.plist"
DATA_DIR="/Library/Application Support/AntiquariansCage"

# Revoke this device's credentials from the console first (Endpoints -> the device -> Revoke credentials / Unenrol),
# then run this script to remove the local agent.
launchctl bootout system "$PLIST" 2>/dev/null || launchctl unload -w "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
rm -rf /usr/local/cage-agent
[[ -n "$PURGE" ]] && rm -rf "$DATA_DIR"
echo "Cage agent removed.${PURGE:+ (state purged)}"
echo "You may also remove the agent's Screen Recording / Accessibility entries in System Settings > Privacy & Security."
