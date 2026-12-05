"""Low-level mouse/keyboard injection for remote screen control (Windows SendInput via ctypes).

Off Windows every function is a no-op (input injection on X11 is a future enhancement); on Windows the agent runs in
the interactive desktop session, so SendInput reaches that session. VK maps JS KeyboardEvent.code → Windows virtual
key; unmapped printable characters are typed as Unicode keystrokes instead.
"""
from __future__ import annotations

import os
import subprocess
import sys

# The agent runs as root on Linux; input injection must target the logged-in user's X display, so the screen
# manager calls set_x11_env() with the DISPLAY/XAUTHORITY of the active graphical seat before any injection.
_X11ENV: dict[str, str] = {}


def set_x11_env(display: str | None, xauthority: str | None) -> None:
    _X11ENV.clear()
    if display:
        _X11ENV["DISPLAY"] = display
    if xauthority:
        _X11ENV["XAUTHORITY"] = xauthority


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _user32 = ctypes.windll.user32
    _ULONG_PTR = ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong

    class _MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", _ULONG_PTR)]

    class _KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD), ("dwExtraInfo", _ULONG_PTR)]

    class _UNION(ctypes.Union):
        _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT)]

    class _INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("u", _UNION)]

    _MOUSE, _KEYBOARD = 0, 1
    _MOVE, _LDOWN, _LUP, _RDOWN, _RUP = 0x0001, 0x0002, 0x0004, 0x0008, 0x0010
    _MDOWN, _MUP, _WHEEL = 0x0020, 0x0040, 0x0800
    _KEYUP, _UNICODE = 0x0002, 0x0004
    _BTN = {0: (_LDOWN, _LUP), 1: (_MDOWN, _MUP), 2: (_RDOWN, _RUP)}

    def _send_mouse(flags: int, data: int = 0) -> None:
        inp = _INPUT(type=_MOUSE, u=_UNION(mi=_MOUSEINPUT(0, 0, data & 0xFFFFFFFF, flags, 0, 0)))
        _user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))

    def _send_key(vk: int, scan: int, flags: int) -> None:
        inp = _INPUT(type=_KEYBOARD, u=_UNION(ki=_KEYBDINPUT(vk, scan, flags, 0, 0)))
        _user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))

    def move(x: int, y: int) -> None:
        _user32.SetCursorPos(int(x), int(y))

    def button(b: int, down: bool) -> None:
        downf, upf = _BTN.get(b, _BTN[0])
        _send_mouse(downf if down else upf)

    def wheel(dy: int) -> None:
        _send_mouse(_WHEEL, 120 if dy < 0 else -120)  # JS deltaY>0 = scroll down → negative WHEEL delta

    def key_vk(vk: int, down: bool) -> None:
        _send_key(vk, 0, 0 if down else _KEYUP)

    def key_unicode(ch: str) -> None:
        code = ord(ch)
        _send_key(0, code, _UNICODE)
        _send_key(0, code, _UNICODE | _KEYUP)

    def key_x11(code: str, key: str, down: bool) -> None:  # unused on Windows (VK path is used)
        return
elif sys.platform.startswith("linux"):
    # Linux X11 injection via xdotool (no extra Python dependency). The agent is root, so each xdotool call carries
    # the user's DISPLAY/XAUTHORITY (set via set_x11_env). Modifier keys stay held across separate xdotool processes
    # because the key press/release goes to the same X server. Wayland is NOT covered here (xdotool is X11-only) —
    # that is a follow-up (ydotool / /dev/uinput). key_vk/key_unicode are unused on Linux; _Injector uses key_x11.
    _log = __import__("logging").getLogger("cage_agent.winput")

    # JS KeyboardEvent.code -> X11 keysym name (lowercase letters; Shift is sent as its own key event by the operator).
    _XKEYSYM: dict[str, str] = {}
    for _c in range(ord("A"), ord("Z") + 1):
        _XKEYSYM[f"Key{chr(_c)}"] = chr(_c).lower()
    for _d in range(10):
        _XKEYSYM[f"Digit{_d}"] = str(_d)
    for _i in range(1, 13):
        _XKEYSYM[f"F{_i}"] = f"F{_i}"
    _XKEYSYM.update({
        "Enter": "Return", "NumpadEnter": "KP_Enter", "Backspace": "BackSpace", "Tab": "Tab", "Escape": "Escape",
        "Space": "space", "Delete": "Delete", "Insert": "Insert", "Home": "Home", "End": "End",
        "PageUp": "Prior", "PageDown": "Next", "ArrowLeft": "Left", "ArrowUp": "Up", "ArrowRight": "Right",
        "ArrowDown": "Down", "CapsLock": "Caps_Lock", "ShiftLeft": "Shift_L", "ShiftRight": "Shift_R",
        "ControlLeft": "Control_L", "ControlRight": "Control_R", "AltLeft": "Alt_L", "AltRight": "Alt_R",
        "MetaLeft": "Super_L", "MetaRight": "Super_R", "Minus": "minus", "Equal": "equal",
        "BracketLeft": "bracketleft", "BracketRight": "bracketright", "Backslash": "backslash",
        "Semicolon": "semicolon", "Quote": "apostrophe", "Comma": "comma", "Period": "period",
        "Slash": "slash", "Backquote": "grave",
    })

    def _xdo(*args: str) -> None:
        try:
            subprocess.run(["xdotool", *args], env={**os.environ, **_X11ENV},
                           check=False, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as exc:  # xdotool missing / X unreachable — don't kill the stream
            _log.debug("xdotool failed (%s): %s", " ".join(args[:1]), exc)

    def move(x: int, y: int) -> None:
        _xdo("mousemove", "--sync", str(int(x)), str(int(y)))

    def button(b: int, down: bool) -> None:
        btn = {0: "1", 1: "2", 2: "3"}.get(b, "1")  # JS button 0/1/2 -> X 1/2/3 (left/middle/right)
        _xdo("mousedown" if down else "mouseup", btn)

    def wheel(dy: int) -> None:
        _xdo("click", "4" if dy < 0 else "5")  # X buttons 4 (up) / 5 (down)

    def key_vk(vk: int, down: bool) -> None:  # unused on Linux (key_x11 is used)
        return

    def key_unicode(ch: str) -> None:  # unused on Linux (key_x11 is used)
        return

    def key_x11(code: str, key: str, down: bool) -> None:
        sym = _XKEYSYM.get(code)
        if sym is not None:
            _xdo("keydown" if down else "keyup", sym)
            return
        # Unmapped but printable single character: press+release on key-down (mirrors the Windows unicode fallback).
        if down and isinstance(key, str) and len(key) == 1 and key.isprintable():
            _xdo("key", "--", key)
else:  # pragma: no cover - other platforms (e.g. macOS): input injection not implemented yet
    def move(x: int, y: int) -> None: ...
    def button(b: int, down: bool) -> None: ...
    def wheel(dy: int) -> None: ...
    def key_vk(vk: int, down: bool) -> None: ...
    def key_unicode(ch: str) -> None: ...
    def key_x11(code: str, key: str, down: bool) -> None: ...


def _build_vk() -> dict[str, int]:
    m: dict[str, int] = {}
    for c in range(ord("A"), ord("Z") + 1):
        m[f"Key{chr(c)}"] = c
    for d in range(10):
        m[f"Digit{d}"] = 0x30 + d
    for i in range(1, 13):
        m[f"F{i}"] = 0x70 + (i - 1)
    m.update({
        "Enter": 0x0D, "NumpadEnter": 0x0D, "Backspace": 0x08, "Tab": 0x09, "Escape": 0x1B, "Space": 0x20,
        "Delete": 0x2E, "Insert": 0x2D, "Home": 0x24, "End": 0x23, "PageUp": 0x21, "PageDown": 0x22,
        "ArrowLeft": 0x25, "ArrowUp": 0x26, "ArrowRight": 0x27, "ArrowDown": 0x28, "CapsLock": 0x14,
        "ShiftLeft": 0x10, "ShiftRight": 0x10, "ControlLeft": 0x11, "ControlRight": 0x11,
        "AltLeft": 0x12, "AltRight": 0x12, "MetaLeft": 0x5B, "MetaRight": 0x5C,
    })
    return m


VK = _build_vk()
