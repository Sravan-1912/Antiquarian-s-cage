"""Cross-platform text clipboard read/write for the Remote screen feature (clipboard sync between the operator's
browser and the endpoint).

Per platform:
  * Windows — Win32 clipboard via ctypes (CF_UNICODETEXT). The agent runs in the interactive user session, so it
    shares that session's clipboard.
  * Linux   — xclip (X11). The screen manager sets the user's DISPLAY/XAUTHORITY first (see winput.set_x11_env),
    which this module reuses so xclip talks to the right X server.
  * macOS   — pbcopy / pbpaste, inside the console user's Aqua session (the remote-screen worker runs there).

Everything is best-effort: a missing tool or a transient failure returns None (read) or False (write) and is logged
at debug — it never raises, so the stream is never torn down by a clipboard hiccup. Only plain UTF-8 text is synced
(no images / files), and a sane size cap is enforced so a huge clipboard can't flood the relay.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys

from cage_agent.remote.winput import _X11ENV

log = logging.getLogger("cage_agent.clipboard")

MAX_TEXT = 256 * 1024  # cap synced clipboard text at 256 KiB — plenty for text, bounds relay/memory use


def _cap(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT]


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _CF_UNICODETEXT = 13
    _GMEM_MOVEABLE = 0x0002

    def get_text() -> str | None:
        u = ctypes.windll.user32
        k = ctypes.windll.kernel32
        if not u.OpenClipboard(0):
            return None
        try:
            if not u.IsClipboardFormatAvailable(_CF_UNICODETEXT):
                return None
            u.GetClipboardData.restype = ctypes.c_void_p  # HANDLE is pointer-sized — must not be truncated on x64
            h = u.GetClipboardData(_CF_UNICODETEXT)
            if not h:
                return None
            k.GlobalLock.restype = ctypes.c_void_p
            k.GlobalLock.argtypes = [ctypes.c_void_p]
            k.GlobalUnlock.argtypes = [ctypes.c_void_p]
            ptr = k.GlobalLock(ctypes.c_void_p(h))
            if not ptr:
                return None
            try:
                return _cap(ctypes.c_wchar_p(ptr).value or "")
            finally:
                k.GlobalUnlock(ctypes.c_void_p(h))
        except Exception as exc:  # noqa: BLE001 — clipboard access is best-effort
            log.debug("clipboard read failed: %s", exc)
            return None
        finally:
            u.CloseClipboard()

    def set_text(text: str) -> bool:
        text = _cap(text)
        u = ctypes.windll.user32
        k = ctypes.windll.kernel32
        if not u.OpenClipboard(0):
            return False
        try:
            u.EmptyClipboard()
            buf = (len(text) + 1) * ctypes.sizeof(ctypes.c_wchar)
            k.GlobalAlloc.restype = ctypes.c_void_p
            h = k.GlobalAlloc(_GMEM_MOVEABLE, buf)
            if not h:
                return False
            k.GlobalLock.restype = ctypes.c_void_p
            ptr = k.GlobalLock(ctypes.c_void_p(h))
            if not ptr:
                return False
            ctypes.memmove(ptr, ctypes.create_unicode_buffer(text), buf)
            k.GlobalUnlock(ctypes.c_void_p(h))
            if not u.SetClipboardData(_CF_UNICODETEXT, ctypes.c_void_p(h)):
                return False
            return True  # ownership of h passed to the clipboard on success
        except Exception as exc:  # noqa: BLE001
            log.debug("clipboard write failed: %s", exc)
            return False
        finally:
            u.CloseClipboard()

elif sys.platform.startswith("linux"):
    def _env() -> dict:
        return {**os.environ, **_X11ENV}

    def get_text() -> str | None:
        try:
            out = subprocess.run(["xclip", "-selection", "clipboard", "-o"], env=_env(), check=False,
                                 timeout=5, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if out.returncode != 0:
                return None
            return _cap(out.stdout.decode("utf-8", "replace"))
        except (OSError, subprocess.SubprocessError) as exc:
            log.debug("xclip read failed: %s", exc)
            return None

    def set_text(text: str) -> bool:
        text = _cap(text)
        try:
            p = subprocess.run(["xclip", "-selection", "clipboard", "-i"], env=_env(), check=False, timeout=5,
                               input=text.encode("utf-8"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return p.returncode == 0
        except (OSError, subprocess.SubprocessError) as exc:
            log.debug("xclip write failed: %s", exc)
            return False

elif sys.platform == "darwin":
    def get_text() -> str | None:
        try:
            out = subprocess.run(["/usr/bin/pbpaste"], check=False, timeout=5,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if out.returncode != 0:
                return None
            return _cap(out.stdout.decode("utf-8", "replace"))
        except (OSError, subprocess.SubprocessError) as exc:
            log.debug("pbpaste failed: %s", exc)
            return None

    def set_text(text: str) -> bool:
        text = _cap(text)
        try:
            p = subprocess.run(["/usr/bin/pbcopy"], check=False, timeout=5, input=text.encode("utf-8"),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return p.returncode == 0
        except (OSError, subprocess.SubprocessError) as exc:
            log.debug("pbcopy failed: %s", exc)
            return False

else:  # pragma: no cover - other platforms: clipboard sync not implemented
    def get_text() -> str | None:
        return None

    def set_text(text: str) -> bool:
        return False
