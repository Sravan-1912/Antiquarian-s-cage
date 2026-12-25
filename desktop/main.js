// Electron shell for Antiquarian's Cage.
//
// Spawns the bundled PyInstaller backend (cage-backend.exe), waits for it to print its
// loopback port, polls /api/v1/health, then opens the console in a BrowserWindow. The
// backend is killed when the app quits. Only one instance may run at a time.

const { app, BrowserWindow, Menu, shell, dialog } = require("electron");
const { spawn } = require("child_process");
const http = require("http");
const path = require("path");
const fs = require("fs");

let backend = null;
let backendPort = null;
let mainWindow = null;
let appOrigin = null;  // the backend origin the console is loaded from (loopback or a remote/cloud backend)

// --- locate the backend executable -------------------------------------------------------------
function backendExePath() {
  // Packaged: extraResources puts it under <resources>/cage-backend/cage-backend.exe
  const packaged = path.join(process.resourcesPath, "cage-backend", "cage-backend.exe");
  if (fs.existsSync(packaged)) return packaged;
  // Dev: the onedir build sits in the repo at backend/dist/cage-backend/
  const dev = path.join(__dirname, "..", "backend", "dist", "cage-backend", "cage-backend.exe");
  if (fs.existsSync(dev)) return dev;
  return null;
}

// --- backend lifecycle -------------------------------------------------------------------------
function startBackend() {
  return new Promise((resolve, reject) => {
    const exe = backendExePath();
    if (!exe) {
      reject(new Error("Backend executable not found (cage-backend.exe)."));
      return;
    }
    const backendEnv = {
      ...process.env,
      CAGE_NODE_EXECUTABLE: process.execPath,
      CAGE_NODE_MODE: "electron",
      CAGE_RDP_GATEWAY_HOME: app.isPackaged
        ? path.join(process.resourcesPath, "browser-rdp")
        : path.resolve(__dirname, "..", "backend", "browser_rdp"),
      NODE_PATH: app.isPackaged
        ? path.join(process.resourcesPath, "browser-rdp", "node_modules")
        : path.join(__dirname, "node_modules"),
    };
    backend = spawn(exe, [], { windowsHide: true, env: backendEnv });

    let settled = false;
    const onReady = (port) => {
      if (settled) return;
      settled = true;
      backendPort = port;
      resolve(port);
    };

    backend.stdout.on("data", (chunk) => {
      const text = chunk.toString();
      process.stdout.write(`[backend] ${text}`);
      const m = text.match(/CAGE_READY port=(\d+)/);
      if (m) onReady(parseInt(m[1], 10));
    });
    backend.stderr.on("data", (chunk) => process.stderr.write(`[backend] ${chunk}`));
    backend.on("error", (err) => { if (!settled) { settled = true; reject(err); } });
    backend.on("exit", (code) => {
      backend = null;
      if (!settled) { settled = true; reject(new Error(`Backend exited early (code ${code}).`)); }
    });

    // Safety net: don't hang forever if the ready line never arrives.
    setTimeout(() => { if (!settled) { settled = true; reject(new Error("Backend did not start in time.")); } }, 60000);
  });
}

function waitForHealth(port, attempts = 60) {
  return new Promise((resolve, reject) => {
    const tryOnce = (n) => {
      const req = http.get({ host: "127.0.0.1", port, path: "/api/v1/health", timeout: 2000 }, (res) => {
        res.resume();
        if (res.statusCode === 200) return resolve();
        retry(n);
      });
      req.on("error", () => retry(n));
      req.on("timeout", () => { req.destroy(); retry(n); });
    };
    const retry = (n) => {
      if (n <= 0) return reject(new Error("Backend health check never passed."));
      setTimeout(() => tryOnce(n - 1), 500);
    };
    tryOnce(attempts);
  });
}

function stopBackend() {
  if (backend) {
    try { backend.kill(); } catch (_) { /* already gone */ }
    backend = null;
  }
}

// --- MeshCentral URL detection -----------------------------------------------------------------
function isMeshUrl(url) {
  try {
    const u = new URL(url);
    return u.searchParams.has("viewmode") || u.pathname.startsWith("/mesh");
  } catch (_) {
    return false;
  }
}

// --- window ------------------------------------------------------------------------------------
function createWindow(origin) {
  appOrigin = origin;
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    minWidth: 1024,
    minHeight: 700,
    title: "Antiquarian's Cage",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  Menu.setApplicationMenu(null);

  // MeshCentral remote-desktop URLs open in a child Electron window (not the system browser).
  // All other external links open in the system browser.
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (isMeshUrl(url)) {
      return {
        action: "allow",
        overrideBrowserWindowOptions: {
          title: "Remote Desktop — Antiquarian's Cage",
          autoHideMenuBar: true,
          width: 1200,
          height: 800,
        },
      };
    }
    if (!url.startsWith(origin)) {
      shell.openExternal(url);
      return { action: "deny" };
    }
    return { action: "allow" };
  });

  mainWindow.loadURL(`${origin}/`);
  mainWindow.on("closed", () => { mainWindow = null; });
}

// --- app bootstrap -----------------------------------------------------------------------------
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  // Accept self-signed certificates for local MeshCentral (localhost / 127.0.0.1).
  app.on("certificate-error", (event, _wc, url, _err, _cert, callback) => {
    try {
      const h = new URL(url).hostname;
      if (h === "localhost" || h === "127.0.0.1") {
        event.preventDefault();
        callback(true);
        return;
      }
    } catch (_) { /* fall through */ }
    callback(false);
  });

  app.whenReady().then(async () => {
    try {
      // Remote-backend mode: attach to a shared/cloud backend (so endpoints on other networks are reachable and
      // RDP relays through it) instead of spawning the bundled local backend.
      const remote = (process.env.CAGE_REMOTE_BACKEND_URL || "").trim().replace(/\/$/, "");
      if (remote) {
        createWindow(remote);
      } else {
        const port = await startBackend();
        await waitForHealth(port);
        createWindow(`http://127.0.0.1:${port}`);
      }
    } catch (err) {
      dialog.showErrorBox("Antiquarian's Cage", `Could not start the application.\n\n${err.message}`);
      stopBackend();
      app.quit();
    }
  });

  app.on("window-all-closed", () => {
    stopBackend();
    app.quit();
  });

  app.on("before-quit", stopBackend);
  app.on("will-quit", stopBackend);
  process.on("exit", stopBackend);
}
