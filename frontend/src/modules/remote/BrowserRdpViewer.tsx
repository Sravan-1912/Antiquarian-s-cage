import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Dialog } from '@/components/ui/dialog'
import { Alert, Button, Field, Input } from '@/components/ui/primitives'
import { api, describeError } from '@/services/api'

type RdpDesktop = { Start: (host: string, port: number, credentials: Record<string, unknown>) => void; Stop: () => void; m: Record<string, (e: any) => unknown>; onStateChanged?: (_desktop: RdpDesktop, state: number) => void; onConsoleMessageChange?: () => void; consoleMessage?: string }
declare global { interface Window { CreateRDPDesktop?: (canvas: HTMLCanvasElement, path: string) => RdpDesktop } }

function loadScript(src: string) {
  return new Promise<void>((resolve, reject) => {
    if (document.querySelector(`script[data-rdp-src="${src}"]`)) { resolve(); return }
    const script = document.createElement('script'); script.src = src; script.async = false; script.dataset.rdpSrc = src
    script.onload = () => resolve(); script.onerror = () => reject(new Error(`Could not load ${src}`)); document.head.appendChild(script)
  })
}

export function BrowserRdpViewer({ sessionId, hostname, onClose }: { sessionId: string; hostname: string; onClose: () => void }) {
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const desktopRef = useRef<RdpDesktop | null>(null)
  const [credentials, setCredentials] = useState({ domain: '', username: '', password: '' })
  const [started, setStarted] = useState(false)
  const [socketPath, setSocketPath] = useState<string | null>(null)
  const [status, setStatus] = useState('Enter the endpoint credentials to open the browser session.')
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!started || !socketPath || !canvasRef.current || !window.CreateRDPDesktop) return
    const remote = window.CreateRDPDesktop(canvasRef.current, socketPath)
    desktopRef.current = remote
    remote.onStateChanged = (_desktop, state) => setStatus(state === 3 ? 'Connected.' : state === 0 ? 'Disconnected.' : 'Opening the RDP session…')
    remote.onConsoleMessageChange = () => setError(remote.consoleMessage || 'The endpoint rejected the RDP connection.')
    remote.Start('endpoint', 3389, { ...credentials, width: 1280, height: 800 })
    setStatus('Opening the RDP session…')
    return () => { try { remote.Stop() } catch { /* socket may already be closed */ } }
  }, [started, socketPath]) // credentials are fixed when this viewer starts

  useEffect(() => () => { try { desktopRef.current?.Stop() } catch { /* socket may already be closed */ } }, [])

  async function connect(e: FormEvent) {
    e.preventDefault(); setError(null); setStatus('Connecting to the endpoint…')
    try {
      const auth = await api.post<{ operator_token: string; tunnel_path: string }>(`/remote-sessions/${sessionId}/rdp-connect`)
      await loadScript('/mstsc/mstsc.js'); await loadScript('/mstsc/keyboard.js'); await loadScript('/mstsc/rle.js')
      await loadScript('/mstsc/client.js'); await loadScript('/mstsc/canvas.js'); await loadScript('/agent-rdp-0.0.1.js')
      if (!window.CreateRDPDesktop) throw new Error('The browser RDP client did not initialize.')
      const path = `${auth.tunnel_path}?session=${encodeURIComponent(sessionId)}&token=${encodeURIComponent(auth.operator_token)}`
      setSocketPath(path); setStarted(true); setStatus('Opening the RDP session…')
    } catch (err) { setError(describeError(err)); setStatus('Connection failed.') }
  }

  const input = (name: 'mousedown' | 'mouseup' | 'mousemove' | 'mousewheel' | 'contextmenu') => (e: any) => {
    const fn = desktopRef.current?.m[name]
    if (fn) fn(e.nativeEvent ?? e)
  }
  const key = (name: 'handleKeyDown' | 'handleKeyUp') => (e: any) => { const fn = desktopRef.current?.m[name]; if (fn) fn(e) }

  return <Dialog open onOpenChange={(open) => { if (!open) onClose() }} title={`Remote Desktop — ${hostname}`} className="max-w-6xl"
    description="Browser-based RDP over the authenticated endpoint relay. The endpoint displays its active-session banner while connected.">
    {!started ? <form onSubmit={connect} className="space-y-3">
      {error && <Alert tone="danger">{error}</Alert>}
      <Alert tone="info">{status} The password is sent through the authenticated TLS session and is not saved.</Alert>
      <Field label="Domain (optional)" htmlFor="rdp-domain"><Input id="rdp-domain" autoComplete="organization" value={credentials.domain} onChange={(e) => setCredentials({ ...credentials, domain: e.target.value })} /></Field>
      <Field label="Username" htmlFor="rdp-user"><Input id="rdp-user" required autoComplete="username" value={credentials.username} onChange={(e) => setCredentials({ ...credentials, username: e.target.value })} /></Field>
      <Field label="Password" htmlFor="rdp-password"><Input id="rdp-password" required type="password" autoComplete="current-password" value={credentials.password} onChange={(e) => setCredentials({ ...credentials, password: e.target.value })} /></Field>
      <div className="flex justify-end"><Button type="submit">Connect in browser</Button></div>
    </form> : <div className="space-y-2">
      <Alert tone="info">{error || status} · input and session activity are covered by the active audited remote session.</Alert>
      <div className="grid place-items-center overflow-hidden rounded-md border border-ink-700 bg-black">
        <canvas ref={canvasRef} width={1280} height={800} tabIndex={0} className="max-h-[75vh] w-full object-contain outline-none"
          onMouseDown={input('mousedown')} onMouseUp={input('mouseup')} onMouseMove={input('mousemove')} onWheel={input('mousewheel')}
          onContextMenu={(e) => { e.preventDefault(); input('contextmenu')(e) }} onKeyDown={key('handleKeyDown')} onKeyUp={key('handleKeyUp')} />
      </div>
      <div className="flex justify-end"><Button type="button" variant="danger" onClick={onClose}>Disconnect</Button></div>
    </div>}
  </Dialog>
}
