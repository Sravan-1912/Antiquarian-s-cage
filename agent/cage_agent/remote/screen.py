"""Agent-side remote screen control, tunnelled over the backend relay (works on ANY Windows edition — including Home —
and across any network, because the agent captures the screen and injects input itself rather than relying on the
Windows RDP host).

screen.start → show the mandatory on-screen banner (fail closed if it cannot be shown) → open an OUTBOUND relay tunnel
               → stream JPEG frames of the primary monitor to the operator and inject the operator's mouse/keyboard.
screen.end   → stop streaming and close the banner.

Wire protocol over the (binary) relay (the relay copies bytes verbatim and never interprets them, so every message
type below is transparent to the backend — no backend changes are needed for any of these features):
  agent → operator :  b'\\x02' + json{"w","h","monitors":[{"i","label"}],"active"}  (meta; re-sent on monitor switch)
                      b'\\x01' + <jpeg bytes>                                        (each video frame)
                      b'\\x03' + json{"text"}                                        (endpoint clipboard → operator)
                      b'\\x04' + json{"k":...}                                        (file-transfer control + data)
  operator → agent :  utf-8 json :
                      {"t":"m"|"scroll"|"k",...}   mouse / wheel / key (as before)
                      {"t":"mon","i":N}            switch the streamed monitor
                      {"t":"clipget"}              ask for the endpoint clipboard (agent replies with b'\\x03')
                      {"t":"clipset","text":...}   set the endpoint clipboard from the operator
                      {"t":"dl","path":...}        download an endpoint file to the operator (agent streams b'\\x04')
                      {"t":"ul","k":"begin"|"chunk"|"end",...}  upload an operator file to the endpoint

File-transfer frames (opcode 0x04 and the {"t":"ul"} messages) carry their payload bytes base64-encoded inside JSON,
so one decode path (utf-8 JSON) covers every operator→agent message and the operator never has to frame raw bytes.
See remote/filetransfer.py for the filesystem-side safety (fixed upload dir, basename sanitising, size cap, audit).

The agent runs in the interactive user's elevated session, so it can both capture that desktop and inject input into
it. Everything is gated server-side (RBAC) and shows a banner for the whole session, like RDP/shell/assist.
"""
from __future__ import annotations

import asyncio
import json
import logging
import ssl
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from cage_agent.remote import winput as _si
from cage_agent.remote import clipboard as _clip
from cage_agent.remote import filetransfer as _ft
from cage_agent.remote.winput import VK as _VK
from cage_agent.remote.assist import _helper_cmd as _assist_helper_cmd, _interactive
from cage_agent.remote.rdp import _linux_banner_cmd, _linux_gui_session, _ws_url
from cage_agent.remote.rdp import _macos_console_user, _mac_asuser_argv

log = logging.getLogger("cage_agent.screen")
_IS_WIN = sys.platform == "win32"
_IS_MAC = sys.platform == "darwin"
_MAX_W = 1366       # cap the streamed width to bound bandwidth; scaled proportionally
_JPEG_QUALITY = 50
_FPS = 8


def _banner_cmd(p: dict) -> list[str]:
    return [*_assist_helper_cmd("indicator", p), "--kind", "screen"]


@dataclass
class _Live:
    indicator: subprocess.Popen
    stop: threading.Event = field(default_factory=threading.Event)
    tunnel: threading.Thread | None = None
    ended_by_admin: bool = False


class ScreenManager:
    def __init__(self, report: Callable[[str, dict], None], event: Callable[[str, str, str | None], None],
                 server_url: str = "", ca_bundle: str | None = None):
        self.report = report
        self.event = event
        self.server_url = server_url
        self.ca_bundle = ca_bundle
        self.live: dict[str, _Live] = {}
        self._lock = threading.Lock()

    def start(self, env: dict) -> None:
        threading.Thread(target=self._start, args=(env,), name=f"screen-{env['job_id'][:8]}", daemon=True).start()

    def _start(self, env: dict) -> None:
        if _IS_MAC:
            return self._start_macos(env)
        p, job_id, sid = env["parameters"], env["job_id"], env["parameters"]["session_id"]
        # Banner first — the screen is never shared without a visible indicator (fail-closed, same as RDP/shell/assist).
        if _IS_WIN:
            if not _interactive():
                self.report(job_id, {"status": "needs_attention", "detail": "Agent runs in session 0; the mandatory "
                                     "banner cannot be shown, so remote screen was not started"})
                return
            banner_cmd = _banner_cmd(p)
        else:
            gui = _linux_gui_session()
            if gui is None:
                self.report(job_id, {"status": "needs_attention", "detail": "No active graphical desktop session; the "
                                     "mandatory banner cannot be shown, so remote screen was refused."})
                return
            _si.set_x11_env(gui[1], gui[2])  # DISPLAY, XAUTHORITY — so input injection reaches the user's X session
            banner_cmd = _linux_banner_cmd(p, gui)
        try:
            ind = subprocess.Popen(banner_cmd, stdout=subprocess.PIPE, text=True)
        except OSError as exc:
            self.report(job_id, {"status": "failed", "detail": f"Banner could not be shown: {exc}"})
            return
        live = _Live(ind)
        token = p.get("tunnel_token", "")
        if token and self.server_url:
            live.tunnel = threading.Thread(
                target=_run_screen_tunnel, args=(self.server_url, self.ca_bundle, sid, token, live.stop),
                name=f"screen-tunnel-{sid[:8]}", daemon=True)
            live.tunnel.start()
        with self._lock:
            self.live[sid] = live
        self.report(job_id, {"status": "succeeded", "detail": "Remote screen active (relayed); view from the console"})
        out, _ = ind.communicate()  # blocks until the banner's End button, the timer, or an admin terminates it
        live.stop.set()
        with self._lock:
            live = self.live.pop(sid, None)
        if live and live.ended_by_admin:
            return
        self.event(sid, "ended_by_user", "Banner closed on endpoint")

    def _start_macos(self, env: dict) -> None:
        """macOS: a root LaunchDaemon has no window-server connection, so capture (CGDisplay/mss) and injection
        (CGEvent) must run inside the logged-in user's Aqua session. We launch a `remote-screen-worker` as that user
        via `launchctl asuser`; the worker shows the mandatory banner AND runs the capture/inject tunnel, and prints
        {"ended": ...} when it stops. The session token + server URL are handed over stdin (never argv/ps). Fail
        closed when nobody is logged in at the GUI, exactly like the Windows session-0 and Linux no-GUI cases."""
        import json as _json
        p, job_id, sid = env["parameters"], env["job_id"], env["parameters"]["session_id"]
        who = _macos_console_user()
        if who is None:
            self.report(job_id, {"status": "needs_attention", "detail": "No user is logged in at the macOS screen; the "
                                 "mandatory banner cannot be shown, so remote screen was refused."})
            return
        user, uid = who
        inner = ["remote-screen-worker", "--session", sid, "--requester", str(p.get("requested_by", "IT administrator")),
                 "--reason", str(p.get("reason", "")), "--minutes", str(p["max_minutes"])]
        worker_cmd = _mac_asuser_argv(user, uid, inner)
        try:
            ind = subprocess.Popen(worker_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                   start_new_session=True)
        except OSError as exc:
            self.report(job_id, {"status": "failed", "detail": f"Remote-screen worker could not start: {exc}"})
            return
        # Hand the secret (per-session relay token) + server details over stdin, not argv.
        cfg = {"server_url": self.server_url, "ca_bundle": self.ca_bundle, "token": p.get("tunnel_token", "")}
        try:
            ind.stdin.write(_json.dumps(cfg) + "\n")
            ind.stdin.flush()
        except OSError as exc:
            ind.terminate()
            self.report(job_id, {"status": "failed", "detail": f"Could not hand off to the worker: {exc}"})
            return
        live = _Live(ind)
        with self._lock:
            self.live[sid] = live
        self.report(job_id, {"status": "succeeded", "detail": "Remote screen active (relayed); view from the console"})
        out = ind.stdout.read()  # blocks until the worker exits (banner End / timer, or admin end via stdin close)
        live.stop.set()
        with self._lock:
            live = self.live.pop(sid, None)
        if live and live.ended_by_admin:
            return
        try:
            ended = _json.loads(out.strip().splitlines()[-1]).get("ended")
        except (ValueError, IndexError):
            ended = "user"
        self.event(sid, "ended_by_user" if ended == "user" else "expired",
                   "Banner closed on endpoint" if ended == "user" else "Session timer expired")

    def end(self, env: dict) -> None:
        sid = env["parameters"]["session_id"]
        with self._lock:
            live = self.live.get(sid)
            if live:
                live.ended_by_admin = True
                live.stop.set()
                if _IS_MAC:
                    _close_worker(live.indicator)  # closing stdin tells the user-session worker to exit (banner + stream)
                else:
                    live.indicator.terminate()
        self.report(env["job_id"], {"status": "succeeded", "detail": "Remote screen ended"})

    def end_all(self) -> None:
        with self._lock:
            sessions = list(self.live.items())
        for sid, live in sessions:
            live.ended_by_admin = True
            live.stop.set()
            if _IS_MAC:
                _close_worker(live.indicator)
            else:
                live.indicator.terminate()
            self.event(sid, "terminated", "Agent stopping")


def _close_worker(proc: subprocess.Popen) -> None:
    """Tell the macOS user-session worker to exit: close its stdin (the worker watches for EOF and exits, taking its
    banner + stream with it), then terminate the launch chain as a backstop."""
    try:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
    except OSError:
        pass
    try:
        import os
        import signal
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)  # the chain runs in its own session (start_new_session=True)
    except (OSError, ProcessLookupError):
        try:
            proc.terminate()
        except OSError:
            pass


def _run_screen_tunnel(server_url, ca_bundle, session_id, token, stop) -> None:
    url = _ws_url(server_url, session_id, token)
    ctx = None
    if url.startswith("wss://"):
        ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else ssl.create_default_context()
    try:
        asyncio.run(_screen_main(url, ctx, stop))
    except Exception as exc:  # noqa: BLE001
        log.warning("screen tunnel stopped: %s", exc)


async def _screen_main(url, ctx, stop) -> None:
    import websockets
    while not stop.is_set():
        try:
            async with websockets.connect(url, ssl=ctx, max_size=None, open_timeout=20, ping_interval=20) as ws:
                await _screen_bridge(ws, stop)
        except Exception as exc:  # noqa: BLE001
            log.debug("screen tunnel reconnect after: %s", exc)
        if not stop.is_set():
            await asyncio.sleep(1)


async def _screen_bridge(ws, stop) -> None:
    import base64

    cap = _Capturer()
    inj = _Injector(cap)
    # Inject the operator's input on ONE dedicated thread that ONLY ever injects (it never captures). The agent runs as
    # a hidden scheduled task, so a thread must bind to the live input desktop (SetThreadDesktop, via _bind_input_desktop)
    # for SendInput/SetCursorPos to land on the desktop the user sees. Capture threads do bind — but injection used to
    # run via asyncio.to_thread, which REUSES the same pool threads after they had created mss/GDI resources for a frame
    # grab, and SetThreadDesktop fails on a thread that already owns windows/GDI. Injected input then went to the agent's
    # own hidden desktop and the cursor never moved, even though the stream (read off the physical screen DC) looked fine.
    # A clean injection-only thread can always rebind, and also follows lock/unlock + the UAC secure desktop per event.
    import queue as _queue
    inj_q: _queue.Queue = _queue.Queue(maxsize=512)

    def _inject_loop() -> None:
        diag = 0  # TEMP: log the first few injections in detail so we can see WHY input doesn't land
        while True:
            ev = inj_q.get()
            if ev is None:  # sentinel pushed on teardown
                return
            if _IS_WIN and diag < 15 and ev.get("t") == "m":
                diag += 1
                try:
                    import ctypes
                    u, kern = ctypes.windll.user32, ctypes.windll.kernel32

                    class _PT(ctypes.Structure):
                        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

                    def _desk_name() -> str:
                        h = u.GetThreadDesktop(kern.GetCurrentThreadId())
                        buf = ctypes.create_unicode_buffer(128)
                        need = ctypes.c_uint(0)
                        u.GetUserObjectInformationW(ctypes.c_void_p(h), 2, buf, 128, ctypes.byref(need))  # UOI_NAME=2
                        return buf.value

                    before = _PT()
                    u.GetCursorPos(ctypes.byref(before))
                    inj.handle(ev)  # binds the input desktop, then SetCursorPos/SendInput
                    after = _PT()
                    u.GetCursorPos(ctypes.byref(after))
                    log.info("INJDIAG desk=%s cursor=(%d,%d)->(%d,%d) ev=%s cap=%dx%d@%d,%d",
                             _desk_name(), before.x, before.y, after.x, after.y,
                             {k: ev.get(k) for k in ("x", "y", "e", "b")},
                             cap.screen_w, cap.screen_h, cap.origin_x, cap.origin_y)
                except Exception as exc:  # noqa: BLE001
                    log.info("INJDIAG error: %r", exc)
                continue
            inj.handle(ev)  # handle() rebinds the input desktop first (Windows) before SendInput/SetCursorPos

    inj_thread = threading.Thread(target=_inject_loop, name="screen-inject", daemon=True)
    inj_thread.start()
    send_lock = asyncio.Lock()  # websockets send isn't safe to call concurrently — serialise frames/clipboard/files
    resend_meta = asyncio.Event()  # set when the operator switches monitor → send_frames emits a fresh meta frame
    uploads: dict[str, object] = {}  # upload id -> open file handle (operator → endpoint)
    up_paths: dict[str, str] = {}    # upload id -> destination path (for the ack / abort-cleanup)
    bytes_in: dict[str, int] = {}

    async def safe_send(data: bytes) -> None:
        async with send_lock:
            await ws.send(data)

    def _meta() -> bytes:
        return b"\x02" + json.dumps(
            {"w": cap.out_w, "h": cap.out_h, "monitors": cap.monitors, "active": cap.active}).encode()

    await safe_send(_meta())
    interval = 1.0 / max(1, _FPS)

    async def send_frames() -> None:
        loop = asyncio.get_event_loop()
        while not stop.is_set():
            t0 = loop.time()
            if resend_meta.is_set():
                resend_meta.clear()
                await safe_send(_meta())
            jpeg = await asyncio.to_thread(cap.grab_jpeg)
            if jpeg:
                await safe_send(b"\x01" + jpeg)
            await asyncio.sleep(max(0.0, interval - (loop.time() - t0)))

    async def clip_watch() -> None:
        """Push the endpoint clipboard to the operator whenever it changes, so an endpoint copy can be pasted in the
        operator's browser. Operator→endpoint uses the explicit {"t":"clipset"} message (recv path)."""
        last = None
        while not stop.is_set():
            await asyncio.sleep(1.2)
            text = await asyncio.to_thread(_clip.get_text)
            if text and text != last:
                last = text
                await safe_send(b"\x03" + json.dumps({"text": text}).encode())

    async def send_download(path: str) -> None:
        """Stream an endpoint file to the operator as 0x04 frames (offer → chunk* → done), bounded by the size cap."""
        import os as _os
        try:
            if not path or not _os.path.isfile(path):
                await safe_send(b"\x04" + json.dumps({"k": "error", "detail": "No such file on the endpoint"}).encode())
                return
            size = _os.path.getsize(path)
            if size > _ft.MAX_BYTES:
                await safe_send(b"\x04" + json.dumps(
                    {"k": "error", "detail": f"File is too large (> {_ft.MAX_BYTES // (1024 * 1024)} MiB)"}).encode())
                return
            name = _os.path.basename(path)
            await safe_send(b"\x04" + json.dumps({"k": "dl-begin", "name": name, "size": size}).encode())
            with open(path, "rb") as fh:
                seq = 0
                while not stop.is_set():
                    buf = await asyncio.to_thread(fh.read, _ft.CHUNK)
                    if not buf:
                        break
                    await safe_send(b"\x04" + json.dumps(
                        {"k": "dl-chunk", "seq": seq, "data": base64.b64encode(buf).decode()}).encode())
                    seq += 1
            await safe_send(b"\x04" + json.dumps({"k": "dl-end", "name": name}).encode())
            log.info("remote-screen download sent: %s (%d bytes)", name, size)
        except Exception as exc:  # noqa: BLE001 — a failed download must not kill the session
            log.warning("download failed: %s", exc)
            await safe_send(b"\x04" + json.dumps({"k": "error", "detail": "Download failed on the endpoint"}).encode())

    def _ul_begin(ev: dict) -> None:
        uid = str(ev.get("id") or "")
        path = _ft.unique_path(_ft.incoming_dir(), str(ev.get("name") or "upload.bin"))
        uploads[uid] = open(path, "wb")
        up_paths[uid] = path
        bytes_in[uid] = 0

    def _ul_chunk(ev: dict) -> bool:
        uid = str(ev.get("id") or "")
        fh = uploads.get(uid)
        if fh is None:
            return False
        data = base64.b64decode(str(ev.get("data") or ""))
        bytes_in[uid] = bytes_in.get(uid, 0) + len(data)
        if bytes_in[uid] > _ft.MAX_BYTES:
            raise ValueError("upload exceeds size cap")
        fh.write(data)  # type: ignore[union-attr]
        return True

    def _ul_end(uid: str) -> str:
        fh = uploads.pop(uid, None)
        path = up_paths.pop(uid, "")
        if fh is not None:
            fh.close()  # type: ignore[union-attr]
        n = bytes_in.pop(uid, 0)
        log.info("remote-screen upload received: %s (%d bytes)", path, n)
        return path

    def _ul_abort(uid: str) -> None:
        import os as _os
        fh = uploads.pop(uid, None)
        path = up_paths.pop(uid, "")
        if fh is not None:
            try:
                fh.close()  # type: ignore[union-attr]
            except Exception:  # noqa: BLE001
                pass
        if path:
            try:
                _os.remove(path)
            except OSError:
                pass
        bytes_in.pop(uid, None)

    async def recv_input() -> None:
        async for msg in ws:
            raw = msg if isinstance(msg, (bytes, bytearray)) else msg.encode()
            try:
                ev = json.loads(raw.decode("utf-8"))
            except Exception:  # noqa: BLE001
                continue
            t = ev.get("t")
            if t in ("m", "scroll", "k"):
                try:
                    inj_q.put_nowait(ev)  # hand off to the dedicated injection thread (serialised, desktop-bound)
                except _queue.Full:
                    pass  # drop input under backpressure rather than stalling the receive loop
            elif t == "mon":
                if cap.set_monitor(int(ev.get("i", cap.active))):
                    resend_meta.set()
            elif t == "clipget":
                text = await asyncio.to_thread(_clip.get_text)
                await safe_send(b"\x03" + json.dumps({"text": text or ""}).encode())
            elif t == "clipset":
                await asyncio.to_thread(_clip.set_text, str(ev.get("text") or ""))
            elif t == "dl":
                asyncio.create_task(send_download(str(ev.get("path") or "")))
            elif t == "ul":
                uid = str(ev.get("id") or "")
                k = ev.get("k")
                try:
                    if k == "begin":
                        await asyncio.to_thread(_ul_begin, ev)
                    elif k == "chunk":
                        if not await asyncio.to_thread(_ul_chunk, ev):
                            continue
                    elif k == "end":
                        path = await asyncio.to_thread(_ul_end, uid)
                        await safe_send(b"\x04" + json.dumps(
                            {"k": "ul-done", "id": uid, "path": path}).encode())
                except Exception as exc:  # noqa: BLE001 — a bad upload aborts that transfer, not the session
                    log.warning("upload failed: %s", exc)
                    await asyncio.to_thread(_ul_abort, uid)
                    await safe_send(b"\x04" + json.dumps(
                        {"k": "error", "id": uid, "detail": "Upload failed on the endpoint"}).encode())

    t1 = asyncio.create_task(send_frames())
    t2 = asyncio.create_task(recv_input())
    t3 = asyncio.create_task(clip_watch())
    try:
        await asyncio.wait({t1, t2, t3}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in (t1, t2, t3):
            t.cancel()
        await asyncio.gather(t1, t2, t3, return_exceptions=True)
        for uid in list(uploads):
            _ul_abort(uid)  # drop any half-finished upload if the session ends mid-transfer
        inj_q.put(None)  # stop the dedicated injection thread
        cap.close()


_desktop_tls = threading.local()


def _bind_input_desktop() -> None:
    """Bind the CURRENT thread to the active input desktop (Winsta0\\Default, or the live secure/switched desktop).

    The agent runs as an elevated, HIDDEN scheduled task, which Windows often places on a non-interactive desktop
    inside the user's session. mss then captures a BLACK frame and SendInput goes nowhere. Re-attaching the calling
    thread to the input desktop before each grab/inject fixes that, and because it re-reads the input desktop every
    time it also follows lock/unlock and the UAC secure desktop. No-op off Windows; best-effort (never raises)."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        u = ctypes.windll.user32
        u.OpenInputDesktop.restype = ctypes.c_void_p          # HDESK is pointer-sized — must not be truncated on x64
        u.OpenInputDesktop.argtypes = [ctypes.c_uint, ctypes.c_bool, ctypes.c_uint]
        u.SetThreadDesktop.argtypes = [ctypes.c_void_p]
        u.SetThreadDesktop.restype = ctypes.c_bool
        u.CloseDesktop.argtypes = [ctypes.c_void_p]
        GENERIC_ALL = 0x10000000
        hdesk = u.OpenInputDesktop(0, False, GENERIC_ALL)
        if not hdesk:
            if getattr(_desktop_tls, "diag", 0) < 10:  # TEMP diagnostic
                _desktop_tls.diag = getattr(_desktop_tls, "diag", 0) + 1
                log.info("INJDIAG bind: OpenInputDesktop FAILED (err=%d)", ctypes.windll.kernel32.GetLastError())
            return
        bound = bool(u.SetThreadDesktop(hdesk))
        if getattr(_desktop_tls, "diag", 0) < 10:  # TEMP diagnostic
            _desktop_tls.diag = getattr(_desktop_tls, "diag", 0) + 1
            log.info("INJDIAG bind: OpenInputDesktop=ok SetThreadDesktop=%s (err=%d) thread=%s",
                     bound, 0 if bound else ctypes.windll.kernel32.GetLastError(), threading.current_thread().name)
        if bound:
            prev = getattr(_desktop_tls, "hdesk", None)
            if prev and prev != hdesk:
                u.CloseDesktop(prev)  # the previous desktop is detached now; close it to avoid a per-switch handle leak
            _desktop_tls.hdesk = hdesk
        else:
            u.CloseDesktop(hdesk)
    except Exception as exc:  # noqa: BLE001 — desktop binding is best-effort; a failure just means a possibly-black frame
        log.debug("input-desktop bind failed: %s", exc)


class _Capturer:
    """Grabs one monitor with mss, scales it down and JPEG-encodes it with Pillow. Supports multi-monitor endpoints:
    it enumerates the physical monitors and can switch which one is streamed (set_monitor), recomputing the scaled
    output size and exposing the monitor's virtual-desktop origin so input lands on the right display."""

    def __init__(self) -> None:
        import mss
        self._sct = mss.mss()
        # mss.monitors[0] is the whole virtual desktop (all screens); [1..N] are the physical monitors.
        self._phys = self._sct.monitors[1:] or [self._sct.monitors[0]]
        self.active = 1  # 1-based index into mss.monitors (matches the labels we advertise)
        self._apply(0)

    def _apply(self, phys_index: int) -> None:
        self._mon = self._phys[phys_index]
        self.screen_w = int(self._mon["width"])
        self.screen_h = int(self._mon["height"])
        self.origin_x = int(self._mon.get("left", 0))   # virtual-desktop offset → added to injected input coords
        self.origin_y = int(self._mon.get("top", 0))
        scale = min(1.0, _MAX_W / self.screen_w) if self.screen_w else 1.0
        self.out_w = max(1, int(self.screen_w * scale))
        self.out_h = max(1, int(self.screen_h * scale))

    @property
    def monitors(self) -> list[dict]:
        return [{"i": i + 1, "label": f"Monitor {i + 1} ({int(m['width'])}×{int(m['height'])})"}
                for i, m in enumerate(self._phys)]

    def set_monitor(self, i: int) -> bool:
        """Switch to 1-based monitor index `i` (as advertised in `monitors`). Returns True if it actually changed."""
        if i == self.active or not (1 <= i <= len(self._phys)):
            return False
        self.active = i
        self._apply(i - 1)
        return True

    def grab_jpeg(self) -> bytes | None:
        try:
            from io import BytesIO
            import mss
            from PIL import Image
            _bind_input_desktop()  # bind THIS worker thread to the live desktop, else the grab is black
            # Fresh mss on the now-bound thread: mss caches its device context per thread/desktop, so a fresh one
            # guarantees the DC is on the current input desktop (and keeps following lock/unlock + UAC switches).
            with mss.mss() as sct:
                shot = sct.grab(self._mon)
            img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
            if (self.out_w, self.out_h) != shot.size:
                img = img.resize((self.out_w, self.out_h), Image.BILINEAR)
            buf = BytesIO()
            img.save(buf, format="JPEG", quality=_JPEG_QUALITY)
            return buf.getvalue()
        except Exception as exc:  # noqa: BLE001 — a transient grab failure must not kill the stream
            log.debug("frame grab failed: %s", exc)
            return None

    def close(self) -> None:
        try:
            self._sct.close()
        except Exception:  # noqa: BLE001
            pass


class _Injector:
    """Injects the operator's mouse/keyboard into the interactive desktop (Windows: SendInput via ctypes). Reads the
    capturer's live geometry so a monitor switch is picked up automatically (coords are scaled to the active
    monitor's size and offset by its virtual-desktop origin, so input lands on the monitor being viewed)."""

    def __init__(self, cap: _Capturer) -> None:
        self.cap = cap

    def handle(self, ev: dict) -> None:
        try:
            if _IS_WIN:
                _bind_input_desktop()  # SendInput targets the calling thread's desktop; bind to the live input desktop
            t = ev.get("t")
            if t == "m":
                self._mouse(ev)
            elif t == "scroll":
                _si.wheel(int(ev.get("dy", 0)))
            elif t == "k":
                self._key(ev)
        except Exception as exc:  # noqa: BLE001 — never let one bad event tear down the session
            log.debug("input event skipped: %s", exc)

    def _mouse(self, ev: dict) -> None:
        x = self.cap.origin_x + int(max(0.0, min(1.0, float(ev.get("x", 0)))) * self.cap.screen_w)
        y = self.cap.origin_y + int(max(0.0, min(1.0, float(ev.get("y", 0)))) * self.cap.screen_h)
        _si.move(x, y)
        e, b = ev.get("e"), int(ev.get("b", 0))
        if e == "down":
            _si.button(b, True)
        elif e == "up":
            _si.button(b, False)

    def _key(self, ev: dict) -> None:
        code = str(ev.get("code") or "")
        down = ev.get("e") != "up"
        ch = ev.get("key") or ""
        if _IS_MAC:
            _si.key_mac(code, ch if isinstance(ch, str) else "", down)  # macOS Quartz path (keycode / char fallback)
            return
        if not _IS_WIN:
            _si.key_x11(code, ch if isinstance(ch, str) else "", down)  # Linux X11 path (keysym / char fallback)
            return
        vk = _VK.get(code)
        if vk is not None:
            _si.key_vk(vk, down)
            return
        # printable single character with no mapped code → type it as a Unicode keystroke (on key-down only)
        if down and isinstance(ch, str) and len(ch) == 1 and ch.isprintable():
            _si.key_unicode(ch)


def run_worker(argv: list[str]) -> int:
    """macOS remote-screen worker — runs INSIDE the console user's Aqua session (launched by ScreenManager via
    `launchctl asuser`). It reads a one-line JSON config from stdin ({"server_url","ca_bundle","token"}), shows the
    mandatory on-screen banner in the main thread, and streams the screen / injects input on a background thread.

    It stops — taking the banner and the stream with it — when the user clicks End or the timer expires (prints
    {"ended": "user"|"expired"}), or when the parent agent closes our stdin (admin-initiated end: a background watcher
    sees stdin EOF and exits the process)."""
    import argparse
    import json as _json
    import os
    import threading as _th

    from cage_agent import session_helper

    p = argparse.ArgumentParser(prog="cage-agent remote-screen-worker")
    p.add_argument("--session", required=True)
    p.add_argument("--requester", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--minutes", type=int, required=True)
    a = p.parse_args(argv)

    line = sys.stdin.readline()
    try:
        cfg = _json.loads(line)
    except ValueError:
        print(_json.dumps({"ended": "error", "detail": "no config on stdin"}), flush=True)
        return 2
    server_url, ca_bundle, token = cfg.get("server_url", ""), cfg.get("ca_bundle"), cfg.get("token", "")

    stop = threading.Event()
    if token and server_url:
        _th.Thread(target=_run_screen_tunnel, args=(server_url, ca_bundle, a.session, token, stop),
                   name="screen-worker-tunnel", daemon=True).start()

    def _watch_stdin() -> None:
        try:
            sys.stdin.read()  # blocks until the parent closes our stdin (admin end) or dies
        except Exception:  # noqa: BLE001
            pass
        stop.set()
        os._exit(0)  # hard-exit from this thread: closes the tkinter banner + the stream immediately

    _th.Thread(target=_watch_stdin, name="screen-worker-stdin", daemon=True).start()

    result = session_helper.indicator(a.requester, a.reason, a.minutes, "screen")  # blocks in the main thread
    stop.set()
    print(_json.dumps(result), flush=True)
    return 0
