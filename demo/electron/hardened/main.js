// Hardened reference (Electron main process): isolation, sandbox, a fixed preload, a local page, a strict
// navigation policy. The build renames the N_ names and packs the sources into app.asar.
const { app: N_app, BrowserWindow: N_Window, shell: N_shell, ipcMain: N_ipc } = require("electron");
const N_path = require("path");

const N_ALLOWED = new Set(["https://app.demo.invalid"]);

function N_create() {
  const N_win = new N_Window({
    width: 1000,
    height: 700,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      webSecurity: true,
      sandbox: true,
      preload: N_path.join(__dirname, "preload.js"),
    },
  });
  N_win.loadFile(N_path.join(__dirname, "index.html"));
  N_win.webContents.setWindowOpenHandler(({ url: N_url }) => {
    if (N_ALLOWED.has(new URL(N_url).origin)) {
      N_shell.openExternal(N_url);
    }
    return { action: "deny" };
  });
  N_win.webContents.on("will-navigate", (N_event, N_target) => {
    if (!N_ALLOWED.has(new URL(N_target).origin)) {
      N_event.preventDefault();
    }
  });
}

N_ipc.handle("ping", () => "pong");

N_app.whenReady().then(N_create);
