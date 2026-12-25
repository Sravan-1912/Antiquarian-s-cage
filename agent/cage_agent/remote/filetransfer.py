"""File transfer for the Remote screen feature — operator ⇄ endpoint, tunnelled over the same relay as the screen
stream. Both directions are gated by the screen session itself (the operator already proved, via RBAC, that it may
drive this endpoint to obtain the session's operator token), size-capped, and written to a fixed, predictable
location rather than an operator-chosen path.

Security choices (this runs with the agent's privileges — elevated on Windows, root on Linux/macOS, so it must not
become an arbitrary-write or arbitrary-read primitive beyond what the operator can already do by driving the screen):

  * Uploads land ONLY in a per-user "CageTransfer" folder under the console user's home/Downloads. The operator never
    chooses a path; the filename is reduced to its basename and sanitised (no traversal, no separators, no NUL).
  * A size cap (default 100 MiB) is enforced on both directions; chunks past the cap abort the transfer.
  * Downloads are read from an operator-supplied absolute path, but only regular files within the cap — the operator
    can already open any file via the live screen, so read is intentionally not path-restricted, just bounded.
  * Every completed/aborted transfer is logged (the agent log is itself collected), so transfers are auditable.

Wire format is defined in screen.py (opcode 0x04 agent→operator; {t:"ul"|"dl"} operator→agent); this module only
provides the filesystem-side primitives so screen.py stays focused on the stream.
"""
from __future__ import annotations

import logging
import os
import sys

log = logging.getLogger("cage_agent.filetransfer")

MAX_BYTES = 100 * 1024 * 1024   # 100 MiB cap per transfer, both directions
CHUNK = 64 * 1024               # raw bytes per chunk before base64 (~85 KiB on the wire)
_SUBDIR = "CageTransfer"


def _console_home() -> str:
    """Best-effort home directory of the interactive/console user (where the agent or the macOS worker runs)."""
    home = os.path.expanduser("~")
    if home and home != "~" and os.path.isdir(home):
        return home
    if sys.platform == "win32":
        up = os.environ.get("USERPROFILE")
        if up and os.path.isdir(up):
            return up
    return os.getcwd()


def incoming_dir() -> str:
    """Resolve (and create) the folder uploads land in: <home>/Downloads/CageTransfer if Downloads exists, else
    <home>/CageTransfer. Never operator-controlled."""
    home = _console_home()
    downloads = os.path.join(home, "Downloads")
    base = downloads if os.path.isdir(downloads) else home
    path = os.path.join(base, _SUBDIR)
    os.makedirs(path, exist_ok=True)
    return path


def safe_name(name: str) -> str:
    """Reduce an operator-supplied filename to a safe basename: strip any directory components (both separators),
    drop NUL and control chars, forbid the traversal names, and cap the length."""
    name = (name or "").replace("\x00", "")
    name = name.replace("\\", "/").split("/")[-1]            # basename, regardless of the sender's separators
    name = "".join(c for c in name if c.isprintable()).strip().strip(".")
    name = name or "upload.bin"
    if name in (".", ".."):
        name = "upload.bin"
    return name[:200]


def unique_path(directory: str, name: str) -> str:
    """A non-colliding path inside `directory` for `name` (append ' (1)', ' (2)', … before the extension)."""
    name = safe_name(name)
    candidate = os.path.join(directory, name)
    if not os.path.exists(candidate):
        return candidate
    stem, ext = os.path.splitext(name)
    i = 1
    while True:
        candidate = os.path.join(directory, f"{stem} ({i}){ext}")
        if not os.path.exists(candidate):
            return candidate
        i += 1
