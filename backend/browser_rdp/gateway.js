// Browser RDP gateway based on MeshCentral's GPLv3 node-rdpjs fork.
// The authenticated Python API proxies the browser's WebSocket here. This process joins the
// existing endpoint relay as the operator, decodes RDP, and emits the reference mstsc.js protocol.
const http = require('http');
const { Duplex } = require('stream');
const WebSocket = require('./ws');
const rdp = require('./vendor');

const port = Number(process.env.CAGE_RDP_GATEWAY_PORT || 8765);
const relayBase = process.env.CAGE_RDP_RELAY_URL || 'ws://127.0.0.1:8000/api/v1/rdp/tunnel';
const server = http.createServer((_req, res) => { res.writeHead(404); res.end(); });
const wss = new WebSocket.Server({ server, path: '/browser', maxPayload: 16 * 1024 * 1024 });

class WsSocket extends Duplex {
  constructor(ws) {
    super(); this.ws = ws;
    ws.on('message', (data, isBinary) => { if (isBinary) this.push(Buffer.from(data)); });
    ws.on('close', () => this.push(null));
    ws.on('error', (e) => this.destroy(e));
  }
  connect(_port, _host, cb) { if (this.ws.readyState === WebSocket.OPEN) process.nextTick(cb); else this.ws.once('open', cb); return this; }
  _read() {}
  _write(chunk, _encoding, cb) {
    if (this.ws.readyState !== WebSocket.OPEN) return cb(new Error('RDP relay closed'));
    this.ws.send(chunk, { binary: true }, cb);
  }
  _final(cb) { try { this.ws.close(); } catch {} cb(); }
  _destroy(err, cb) { try { this.ws.close(); } catch {} cb(err); }
}

function send(ws, value) { if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(value)); }

wss.on('connection', (browser, req) => {
  const url = new URL(req.url, 'http://localhost');
  const session = url.searchParams.get('session') || '';
  const token = url.searchParams.get('token') || '';
  if (!/^[0-9a-f-]{36}$/i.test(session) || token.length < 32) { browser.close(4401, 'invalid session token'); return; }

  let relay, client, closed = false;
  const finish = (message) => {
    if (closed) return; closed = true;
    if (message) send(browser, ['rdp-error', 'CAGE_GATEWAY', message]);
    try { client?.close(); } catch {}
    try { relay?.close(); } catch {}
    try { browser.close(); } catch {}
  };
  browser.on('close', () => finish());
  browser.on('error', () => finish());
  browser.on('message', (data, isBinary) => {
    if (isBinary || closed) return;
    let msg; try { msg = JSON.parse(data.toString()); } catch { return; }
    if (!Array.isArray(msg) || msg[0] !== 'infos' || client) return;
    const info = msg[1] || {};
    const credentials = info.credentials || {};
    if (!credentials.username || typeof credentials.password !== 'string') { finish('Enter the endpoint RDP credentials.'); return; }
    relay = new WebSocket(`${relayBase}?session=${encodeURIComponent(session)}&token=${encodeURIComponent(token)}`, { maxPayload: 16 * 1024 * 1024 });
    relay.on('open', () => {
      const socket = new WsSocket(relay);
      const cfg = { logLevel: 'NONE', domain: credentials.domain || '', userName: credentials.username,
        password: credentials.password, enablePerf: true, autoLogin: true,
        screen: { width: Math.min(3840, Math.max(640, Number(info.screen?.width) || 1280)), height: Math.min(2160, Math.max(480, Number(info.screen?.height) || 800)) },
        socket };
      client = rdp.createClient(cfg);
      client.on('connect', () => send(browser, ['rdp-connect']));
      client.on('bitmap', (bitmap) => {
        if (!bitmap || bitmap.data == null) return;
        browser.send(Buffer.from(bitmap.data), { binary: true }); delete bitmap.data; send(browser, ['rdp-bitmap', bitmap]);
      });
      client.on('pointer', (_id, cursor) => send(browser, ['rdp-pointer', cursor || 'default']));
      client.on('clipboard', (clip) => send(browser, ['rdp-clipboard', clip]));
      client.on('close', () => finish());
      client.on('error', (e) => finish(typeof e === 'string' ? e : (e?.err || 'RDP connection failed')));
      client.connect('relay', 3389);
    });
    relay.on('close', () => finish('Endpoint relay disconnected.'));
    relay.on('error', () => finish('Could not connect to the endpoint relay.'));
  });

  browser.on('message', (data, isBinary) => {
    if (isBinary || !client?.connected) return;
    let msg; try { msg = JSON.parse(data.toString()); } catch { return; }
    if (!Array.isArray(msg)) return;
    const [type, x, y, a, b, c] = msg;
    if (type === 'mouse') client.sendPointerEvent(Number(x) || 0, Number(y) || 0, Number(a) || 0, !!b);
    else if (type === 'scancode') {
      const scan = Number(x) || 0;
      client.sendKeyEventScancode(scan & 0xff, !!y, scan > 0xff);
    }
    else if (type === 'wheel') client.sendWheelEvent(Number(x) || 0, Number(y) || 0, Number(a) || 120, !!b, !!c);
    else if (type === 'clipboard') client.setClipboardData(String(x || ''));
  });
});

server.listen(port, '127.0.0.1');
