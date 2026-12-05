#!/usr/bin/env bash
# Build a single-file macOS binary of the Cage agent with PyInstaller. MUST be run on macOS (the produced Mach-O
# binary and the bundled pyobjc/Quartz frameworks are platform-native). Build on the OLDEST macOS you must support;
# newer macOS runs older-target binaries, not the reverse. For a universal (Intel + Apple Silicon) binary, build on
# each arch and `lipo` them together, or build under a universal2 Python.
#
#   cd agent && ./installer/macos/build-macos.sh
#
set -euo pipefail
cd "$(dirname "$0")/../.."          # -> agent/

PYTHON="${PYTHON:-python3}"
"$PYTHON" -m venv .buildenv-macos
# shellcheck disable=SC1091
source .buildenv-macos/bin/activate
pip install --upgrade pip
pip install -r requirements.txt pyinstaller

cat > _entry_macos.py <<'PY'
from cage_agent.__main__ import main
import sys
sys.exit(main())
PY

# tkinter (the banner UI) is part of the stdlib but needs the Tcl/Tk framework present in the build Python.
# Quartz + its pyobjc deps are collected so screen capture / input injection work in the console-user worker.
pyinstaller --onefile --name cage-agent \
    --collect-submodules cage_agent \
    --hidden-import psutil \
    --collect-all Quartz \
    --collect-submodules objc \
    _entry_macos.py

rm -f _entry_macos.py
echo
echo "Built: $(pwd)/dist/cage-agent  ($(file -b dist/cage-agent 2>/dev/null || echo Mach-O))"
echo "Next:  sudo ./installer/macos/install.sh --server https://YOUR-SERVER --token XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
echo
echo "For distribution, codesign + notarize the binary (see documentation/15-macos-agent.md):"
echo "  codesign --force --options runtime --timestamp --sign \"Developer ID Application: …\" dist/cage-agent"
