import { useCallback, useEffect, useRef, useState } from 'react'
import { Dialog } from '@/components/ui/dialog'
import { Alert, Button, Input } from '@/components/ui/primitives'
import { Select } from '@/components/ui/ThemedSelect'
import { api, describeError } from '@/services/api'

type Status = 'connecting' | 'open' | 'closed' | 'error'
type Monitor = { i: number; label: string }
type Received = { name: string; url: string; size: number }

const UP_CHUNK = 48 * 1024 // raw bytes per upload chunk (base64-wrapped in JSON on the wire)

// base64 <-> bytes in the browser (file-transfer payloads are base64 inside JSON so one send path covers everything)
const b64enc = (u8: Uint8Array) => { let s = ''; for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s) }
const b64dec = (s: string) => { const bin = atob(s); const u8 = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i); return u8 }

/**
 * Operator viewer for an agent-driven remote-screen session. The endpoint's agent captures the screen and injects
 * input, tunnelled over the backend relay — so it works on any Windows edition (incl. Home) and across any network,
 * with no RDP host. Frames arrive as JPEG (opcode 0x01) with one meta frame (0x02 {w,h,monitors,active}); clipboard
 * (0x03) and file transfer (0x04) ride the same socket. We send mouse/keyboard and control messages as JSON. A banner
 * is shown on the endpoint for the whole session.
 */
export function ScreenViewer({ sessionId, hostname, onClose }: { sessionId: string; hostname: string; onClose: () => void }) {
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const encRef = useRef(new TextEncoder())
  const fileRef = useRef<HTMLInputElement>(null)
  const dlRef = useRef<{ name: string; size: number; chunks: Uint8Array[] } | null>(null)
  const [status, setStatus] = useState<Status>('connecting')
  const [error, setError] = useState<string | null>(null)
  const [dims, setDims] = useState<{ w: number; h: number }>({ w: 1280, h: 720 })
  const [monitors, setMonitors] = useState<Monitor[]>([])
  const [activeMon, setActiveMon] = useState<number>(1)
  const [clip, setClip] = useState<string | null>(null)
  const [xfer, setXfer] = useState<string | null>(null)
  const [received, setReceived] = useState<Received[]>([])
  const [dlPath, setDlPath] = useState('')

  // The backend relay is binary-only (receive_bytes/send_bytes) — a TEXT frame is dropped, so send JSON as a BINARY
  // frame, like ShellTerminal does. One path for input, monitor switch, clipboard and file transfer.
  const send = useCallback((obj: unknown) => {
    const ws = wsRef.current
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(encRef.current.encode(JSON.stringify(obj)))
  }, [])

  useEffect(() => {
    let disposed = false
    let ws: WebSocket | null = null
    let lastMove = 0

    const run = async () => {
      try {
        const t = await api.post<{ operator_token: string; tunnel_path: string }>(`/remote-sessions/${sessionId}/screen-connect`)
        if (disposed) return
        const base = window.location.origin.replace(/^http/, 'ws')
        ws = new WebSocket(`${base}${t.tunnel_path}?session=${encodeURIComponent(sessionId)}&token=${encodeURIComponent(t.operator_token)}`)
        wsRef.current = ws
        ws.binaryType = 'arraybuffer'
        ws.onopen = () => setStatus('open')
        ws.onclose = () => setStatus((s) => (s === 'error' ? s : 'closed'))
        ws.onerror = () => setStatus('error')
        ws.onmessage = async (e) => {
          if (typeof e.data === 'string') return
          const bytes = new Uint8Array(e.data as ArrayBuffer)
          const op = bytes[0]
          const body = bytes.subarray(1)
          if (op === 0x02) {
            try {
              const meta = JSON.parse(new TextDecoder().decode(body))
              if (meta.w && meta.h) setDims({ w: meta.w, h: meta.h })
              if (Array.isArray(meta.monitors)) setMonitors(meta.monitors)
              if (meta.active) setActiveMon(meta.active)
            } catch { /* ignore */ }
          } else if (op === 0x01) {
            const canvas = canvasRef.current
            if (!canvas) return
            try {
              const bmp = await createImageBitmap(new Blob([body], { type: 'image/jpeg' }))
              const ctx = canvas.getContext('2d')
              if (ctx) ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height)
              bmp.close()
            } catch { /* drop a bad frame */ }
          } else if (op === 0x03) {
            try { const m = JSON.parse(new TextDecoder().decode(body)); setClip(typeof m.text === 'string' ? m.text : '') } catch { /* ignore */ }
          } else if (op === 0x04) {
            try { onFileControl(JSON.parse(new TextDecoder().decode(body))) } catch { /* ignore */ }
          }
        }
      } catch (e) {
        if (!disposed) { setError(describeError(e)); setStatus('error') }
      }
    }
    run()

    // Reassemble a download streamed from the endpoint (dl-begin → dl-chunk* → dl-end), then hand the operator a blob.
    const onFileControl = (m: { k?: string; name?: string; size?: number; seq?: number; data?: string; path?: string; detail?: string }) => {
      if (m.k === 'dl-begin') { dlRef.current = { name: m.name || 'download.bin', size: m.size || 0, chunks: [] }; setXfer(`Downloading ${dlRef.current.name}…`) }
      else if (m.k === 'dl-chunk') { if (dlRef.current && typeof m.data === 'string') dlRef.current.chunks.push(b64dec(m.data)) }
      else if (m.k === 'dl-end') {
        const d = dlRef.current; dlRef.current = null
        if (d) {
          const blob = new Blob(d.chunks as BlobPart[])
          const url = URL.createObjectURL(blob)
          setReceived((r) => [{ name: d.name, url, size: blob.size }, ...r])
          setXfer(`Downloaded ${d.name} (${(blob.size / 1024).toFixed(0)} KB)`)
        }
      } else if (m.k === 'ul-done') { setXfer(`Uploaded to endpoint: ${m.path || 'done'}`) }
      else if (m.k === 'error') { setXfer(`Transfer failed: ${m.detail || 'error'}`) }
    }

    // input: map pointer position on the canvas to normalized [0,1] coords the agent scales to the active monitor
    const norm = (ev: { clientX: number; clientY: number }) => {
      const c = canvasRef.current
      if (!c) return null
      const r = c.getBoundingClientRect()
      return { x: Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width)), y: Math.min(1, Math.max(0, (ev.clientY - r.top) / r.height)) }
    }
    const onMove = (ev: MouseEvent) => { const now = performance.now(); if (now - lastMove < 33) return; lastMove = now; const p = norm(ev); if (p) send({ t: 'm', ...p, e: 'move' }) }
    const onDown = (ev: MouseEvent) => { const p = norm(ev); if (p) send({ t: 'm', ...p, b: ev.button, e: 'down' }) }
    const onUp = (ev: MouseEvent) => { const p = norm(ev); if (p) send({ t: 'm', ...p, b: ev.button, e: 'up' }) }
    const onWheel = (ev: WheelEvent) => { ev.preventDefault(); send({ t: 'scroll', dy: ev.deltaY }) }
    const onCtx = (ev: Event) => ev.preventDefault()
    const onKey = (ev: KeyboardEvent) => {
      ev.preventDefault(); ev.stopPropagation()  // forward the key to the endpoint (and don't let Radix close on Escape)
      send({ t: 'k', code: ev.code, key: ev.key, e: ev.type === 'keyup' ? 'up' : 'down' })
    }
    const c = canvasRef.current
    c?.addEventListener('mousemove', onMove)
    c?.addEventListener('mousedown', onDown)
    c?.addEventListener('mouseup', onUp)
    c?.addEventListener('wheel', onWheel, { passive: false })
    c?.addEventListener('contextmenu', onCtx)
    c?.addEventListener('keydown', onKey)
    c?.addEventListener('keyup', onKey)

    return () => {
      disposed = true
      c?.removeEventListener('mousemove', onMove)
      c?.removeEventListener('mousedown', onDown)
      c?.removeEventListener('mouseup', onUp)
      c?.removeEventListener('wheel', onWheel)
      c?.removeEventListener('contextmenu', onCtx)
      c?.removeEventListener('keydown', onKey)
      c?.removeEventListener('keyup', onKey)
      try { ws?.close() } catch { /* ignore */ }
      wsRef.current = null
    }
  }, [sessionId, send])

  // Revoke any object URLs we created for received files when the dialog unmounts.
  useEffect(() => () => { received.forEach((r) => URL.revokeObjectURL(r.url)) }, [received])

  const switchMonitor = (i: number) => { setActiveMon(i); send({ t: 'mon', i }) }

  const sendClipboard = async () => {
    try { const text = await navigator.clipboard.readText(); send({ t: 'clipset', text }); setXfer('Clipboard sent to endpoint') }
    catch { setXfer('Could not read your clipboard (grant clipboard permission or use Ctrl+V on the screen)') }
  }
  const getClipboard = () => { send({ t: 'clipget' }); setXfer('Requested the endpoint clipboard') }
  const copyEndpointClip = async () => { if (clip != null) { try { await navigator.clipboard.writeText(clip); setXfer('Endpoint clipboard copied to yours') } catch { setXfer('Copy blocked by the browser; select the text instead') } } }

  const onPickFile = async (file: File) => {
    if (!file) return
    const id = (crypto as { randomUUID?: () => string }).randomUUID?.() ?? String(Date.now())
    send({ t: 'ul', k: 'begin', id, name: file.name, size: file.size })
    const u8 = new Uint8Array(await file.arrayBuffer())
    for (let off = 0, seq = 0; off < u8.length; off += UP_CHUNK, seq++) {
      send({ t: 'ul', k: 'chunk', id, seq, data: b64enc(u8.subarray(off, off + UP_CHUNK)) })
      setXfer(`Uploading ${file.name}… ${Math.min(100, Math.round(((off + UP_CHUNK) / u8.length) * 100))}%`)
      await new Promise((r) => setTimeout(r, 0)) // yield so the UI updates and the socket drains
    }
    send({ t: 'ul', k: 'end', id })
  }

  const note = { connecting: 'Connecting to the endpoint…', open: 'Connected · click the screen to control it · every session is audited', closed: 'Session closed', error: error ?? 'Connection error' }[status]
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }} title={`Remote screen — ${hostname}`} className="max-w-5xl"
      description="Live screen of the endpoint, relayed over the backend. Click to focus, then use your mouse and keyboard to control it. A banner is shown on the endpoint for the whole session.">
      <div className="space-y-2">
        <Alert tone={status === 'error' ? 'danger' : status === 'open' ? 'success' : 'info'}>{note}</Alert>

        {/* Toolbar: monitor select · clipboard sync · file transfer. Disabled until the socket is open. */}
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {monitors.length > 1 && (
            <label className="flex items-center gap-1">
              <span className="text-silver-600">Monitor</span>
              <Select aria-label="Monitor" value={String(activeMon)} onChange={(e) => switchMonitor(Number(e.target.value))}>
                {monitors.map((m) => <option key={m.i} value={m.i}>{m.label}</option>)}
              </Select>
            </label>
          )}
          <Button type="button" variant="outline" size="sm" disabled={status !== 'open'} onClick={sendClipboard}>Send clipboard →</Button>
          <Button type="button" variant="outline" size="sm" disabled={status !== 'open'} onClick={getClipboard}>← Get clipboard</Button>
          <input ref={fileRef} type="file" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; if (f) onPickFile(f); e.target.value = '' }} />
          <Button type="button" variant="outline" size="sm" disabled={status !== 'open'} onClick={() => fileRef.current?.click()}>Upload file…</Button>
          <span className="flex items-center gap-1">
            <Input className="h-8 w-56 text-xs" placeholder="C:\\path\\on\\endpoint\\file" value={dlPath} onChange={(e) => setDlPath(e.target.value)} aria-label="Endpoint file path to download" />
            <Button type="button" variant="outline" size="sm" disabled={status !== 'open' || !dlPath.trim()} onClick={() => { send({ t: 'dl', path: dlPath.trim() }); setXfer('Requested download…') }}>Download</Button>
          </span>
        </div>
        {(xfer || clip != null) && (
          <div className="flex flex-wrap items-center gap-2 text-xs text-silver-600">
            {xfer && <span>{xfer}</span>}
            {clip != null && <Button type="button" variant="ghost" size="sm" onClick={copyEndpointClip}>Copy endpoint clipboard ({clip.length} chars)</Button>}
            {received.map((r, idx) => <a key={idx} href={r.url} download={r.name} className="underline">{r.name} ({(r.size / 1024).toFixed(0)} KB)</a>)}
          </div>
        )}

        <div className="grid w-full place-items-center overflow-hidden rounded-md border border-ink-700 bg-black">
          <canvas
            ref={canvasRef} width={dims.w} height={dims.h} tabIndex={0}
            className="max-h-[70vh] w-full cursor-crosshair object-contain outline-none"
            style={{ aspectRatio: `${dims.w} / ${dims.h}` }}
          />
        </div>
        <p className="text-xs text-silver-600">Works on any Windows edition — the agent streams the screen and injects your input. Multi-monitor, clipboard sync and file transfer all ride the same audited session. Uploads land in a "CageTransfer" folder in the signed-in user's Downloads. Close this dialog or end the session to disconnect.</p>
      </div>
    </Dialog>
  )
}
