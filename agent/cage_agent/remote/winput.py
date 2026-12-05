"""Low-level mouse/keyboard injection for remote screen control.

Per platform:
  * Windows — SendInput via ctypes (the agent runs in the interactive desktop session, so it reaches it). VK maps
    JS KeyboardEvent.code → Windows virtual key; unmapped printable characters are typed as Unicode keystrokes.
  * Linux   — xdotool (X11 only); the screen manager sets the user's DISPLAY/XAUTHORITY first (key_x11).
  * macOS   — Quartz CGEvent (key_mac). Capture and injection run inside the console user's Aqua session (the
    remote-screen worker is launched via `launchctl asuser`), because a root LaunchDaemon has no window-server
    connection; injection additionally needs the Accessibility TCC grant for that worker.
Everything is a no-op on any other platform, and on macOS if the Quartz framework is unavailable (so a missing
dependency disables remote control rather than crashing the agent).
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

    def key_mac(code: str, key: str, down: bool) -> None:  # unused on Windows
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

    def key_mac(code: str, key: str, down: bool) -> None:  # unused on Linux
        return
elif sys.platform == "darwin":
    # macOS injection via Quartz CGEvent. Runs inside the console user's Aqua session (the remote-screen worker is
    # launched with `launchctl asuser`); CGEventPost then reaches that session. Needs the Accessibility TCC grant for
    # the worker binary. Quartz is imported lazily and guarded: if pyobjc is not bundled, every call is a safe no-op so
    # the rest of the agent keeps running (only remote control is unavailable). key_vk/key_unicode are unused on macOS.
    _log = __import__("logging").getLogger("cage_agent.winput")
    try:
        import Quartz  # type: ignore
        _Q = Quartz
    except Exception as _exc:  # noqa: BLE001 — missing framework must not crash the agent
        _Q = None
        _log.warning("Quartz unavailable; macOS input injection disabled: %s", _exc)

    _pos = [0.0, 0.0]  # last cursor position (CGEvent mouse events require an explicit point)
    _down = [False, False, False]  # left/middle/right button-held state, so moves become drags while held

    # macOS event-type / button constants (kept local so we don't depend on symbol names across pyobjc versions).
    _MOVED, _LDOWN, _LUP, _RDOWN, _RUP, _DRAG, _ODOWN, _OUP, _ODRAG = 5, 1, 2, 3, 4, 6, 25, 26, 27
    _HID = 0            # kCGHIDEventTap
    _SCROLL_LINE = 1    # kCGScrollEventUnitLine
    # JS button 0/1/2 (left/middle/right) → (down type, up type, drag type, CGMouseButton)
    _BTN = {0: (_LDOWN, _LUP, _DRAG, 0), 2: (_RDOWN, _RUP, _ODRAG, 1), 1: (_ODOWN, _OUP, _ODRAG, 2)}

    def _post_mouse(evtype: int, button: int = 0) -> None:
        if _Q is None:
            return
        ev = _Q.CGEventCreateMouseEvent(None, evtype, (_pos[0], _pos[1]), button)
        _Q.CGEventPost(_HID, ev)

    def move(x: int, y: int) -> None:
        _pos[0], _pos[1] = float(x), float(y)
        if _down[0]:
            _post_mouse(_DRAG, 0)
        elif _down[2]:
            _post_mouse(_ODRAG, 1)
        elif _down[1]:
            _post_mouse(_ODRAG, 2)
        else:
            _post_mouse(_MOVED, 0)

    def button(b: int, down: bool) -> None:
        downt, upt, _dragt, cgbtn = _BTN.get(b, _BTN[0])
        if b in (0, 1, 2):
            _down[b] = down
        _post_mouse(downt if down else upt, cgbtn)

    def wheel(dy: int) -> None:
        if _Q is None:
            return
        ev = _Q.CGEventCreateScrollWheelEvent(None, _SCROLL_LINE, 1, 1 if dy < 0 else -1)  # JS deltaY>0 = down
        _Q.CGEventPost(_HID, ev)

    # JS KeyboardEvent.code -> macOS ANSI virtual keycode (kVK_*). Shift etc. arrive as their own key events.
    _MACKEY: dict[str, int] = {}
    for _k, _vk in {"A": 0, "S": 1, "D": 2, "F": 3, "H": 4, "G": 5, "Z": 6, "X": 7, "C": 8, "V": 9, "B": 11,
                    "Q": 12, "W": 13, "E": 14, "R": 15, "Y": 16, "T": 17, "O": 31, "U": 32, "I": 34, "P": 35,
                    "L": 37, "J": 38, "K": 40, "N": 45, "M": 46}.items():
        _MACKEY[f"Key{_k}"] = _vk
    for _dchar, _vk in {"1": 18, "2": 19, "3": 20, "4": 21, "5": 23, "6": 22, "7": 26, "8": 28, "9": 25,
                        "0": 29}.items():
        _MACKEY[f"Digit{_dchar}"] = _vk
    for _fn, _vk in {1: 122, 2: 120, 3: 99, 4: 118, 5: 96, 6: 97, 7: 98, 8: 100, 9: 101, 10: 109, 11: 103,
                     12: 111}.items():
        _MACKEY[f"F{_fn}"] = _vk
    _MACKEY.update({
        "Return": 36, "Enter": 36, "NumpadEnter": 76, "Tab": 48, "Space": 49, "Backspace": 51, "Delete": 117,
        "Escape": 53, "Minus": 27, "Equal": 24, "BracketLeft": 33, "BracketRight": 30, "Backslash": 42,
        "Semicolon": 41, "Quote": 39, "Comma": 43, "Period": 47, "Slash": 44, "Backquote": 50,
        "Home": 115, "End": 119, "PageUp": 116, "PageDown": 121, "Insert": 114,
        "ArrowLeft": 123, "ArrowRight": 124, "ArrowDown": 125, "ArrowUp": 126, "CapsLock": 57,
        "ShiftLeft": 56, "ShiftRight": 60, "ControlLeft": 59, "ControlRight": 62,
        "AltLeft": 58, "AltRight": 61, "MetaLeft": 55, "MetaRight": 54,
    })

    def key_vk(vk: int, down: bool) -> None:  # unused on macOS
        return

    def key_unicode(ch: str) -> None:  # unused on macOS (key_mac handles the char fallback)
        return

    def key_x11(code: str, key: str, down: bool) -> None:  # unused on macOS
        return

    def key_mac(code: str, key: str, down: bool) -> None:
        if _Q is None:
            return
        kc = _MACKEY.get(code)
        if kc is not None:
            ev = _Q.CGEventCreateKeyboardEvent(None, kc, down)
            _Q.CGEventPost(_HID, ev)
            return
        # Unmapped but printable single character: send it as a Unicode keystroke (press+release on key-down only),
        # mirroring the Windows/Linux fallbacks.
        if down and isinstance(key, str) and len(key) == 1 and key.isprintable():
            for state in (True, False):
                ev = _Q.CGEventCreateKeyboardEvent(None, 0, state)
                _Q.CGEventKeyboardSetUnicodeString(ev, len(key), key)
                _Q.CGEventPost(_HID, ev)
else:  # pragma: no cover - other platforms: input injection not implemented
    def move(x: int, y: int) -> None: ...
    def button(b: int, down: bool) -> None: ...
    def wheel(dy: int) -> None: ...
    def key_vk(vk: int, down: bool) -> None: ...
    def key_unicode(ch: str) -> None: ...
    def key_x11(code: str, key: str, down: bool) -> None: ...
    def key_mac(code: str, key: str, down: bool) -> None: ...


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
