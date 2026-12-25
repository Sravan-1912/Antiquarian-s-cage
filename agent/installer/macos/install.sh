#!/usr/bin/env bash
# Install, enrol and start the Cage agent as a macOS LaunchDaemon. Run as root (sudo).
#
#   sudo ./installer/macos/install.sh --server https://your-server --token XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
#
# Options:
#   --server URL     the Cage server (https; the console's address)
#   --token  TOKEN   one-time enrolment token from the console (Endpoints -> Enrol an endpoint)
#   --binary PATH    path to the built cage-agent binary (default: ./dist/cage-agent)
#   --insecure       allow http:// for a localhost dev server (adds --allow-insecure-localhost)
set -euo pipefail

SERVER="" TOKEN="" BINARY="" INSECURE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2;;
    --token)  TOKEN="$2";  shift 2;;
    --binary) BINARY="$2"; shift 2;;
    --insecure) INSECURE="--allow-insecure-localhost"; shift;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
[[ -n "$SERVER" && -n "$TOKEN" ]] || { echo "Both --server and --token are required." >&2; exit 2; }

HERE="$(cd "$(dirname "$0")" && pwd)"
BINARY="${BINARY:-$HERE/../../dist/cage-agent}"
[[ -x "$BINARY" ]] || { echo "Agent binary not found at $BINARY (build it first with build-macos.sh)." >&2; exit 1; }

INSTALL_DIR="/usr/local/cage-agent"
DATA_DIR="/Library/Application Support/AntiquariansCage"
PLIST="/Library/LaunchDaemons/com.antiquarianscage.agent.plist"

install -d -m 0755 "$INSTALL_DIR"
install -m 0755 "$BINARY" "$INSTALL_DIR/cage-agent"
install -d -m 0700 "$DATA_DIR"
install -d -m 0700 "$DATA_DIR/logs"

echo "Enrolling with $SERVER ..."
"$INSTALL_DIR/cage-agent" enroll --server "$SERVER" --token "$TOKEN" \
    --data-dir "$DATA_DIR" --key-scope machine $INSECURE

install -m 0644 "$HERE/com.antiquarianscage.agent.plist" "$PLIST"
chown root:wheel "$PLIST"
# bootstrap (modern) with a fallback to legacy load for older macOS.
launchctl bootstrap system "$PLIST" 2>/dev/null || launchctl load -w "$PLIST"
launchctl enable system/com.antiquarianscage.agent 2>/dev/null || true

echo
echo "Installed and running. The endpoint should appear in the console under Endpoints shortly."
echo "Logs:   tail -f \"$DATA_DIR/logs/agent.log\""
echo
echo "IMPORTANT — grant these in System Settings > Privacy & Security so Remote screen works:"
echo "  • Screen Recording  -> allow /usr/local/cage-agent/cage-agent"
echo "  • Accessibility     -> allow /usr/local/cage-agent/cage-agent"
echo "Remove: ./installer/macos/uninstall.sh"
