// VULNERABLE demo (Electron main process): Node in the renderer, no isolation, no sandbox, web security off,
// DevTools opened from code, a remote page, plain http. Every secret is fake.
const { app, BrowserWindow, shell, ipcMain } = require("electron");
const childProcess = require("child_process");
const path = require("path");

const API_KEY = "AKIA" + "DEMO0FAKE1KEY2XY";

function createWindow() {
  const win = new BrowserWindow({
    width: 1000,
    height: 700,
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: false,
      webSecurity: false,
      sandbox: false,
      enableRemoteModule: true,
      allowRunningInsecureContent: true,
    },
  });
  win.loadURL("http://app.demo.invalid/index.html");
  win.webContents.openDevTools();
  win.webContents.on("new-window", (event, url) => shell.openExternal(url));
}

ipcMain.handle("run", (event, command) => childProcess.execSync(command).toString());

app.whenReady().then(createWindow);
app.commandLine.appendSwitch("remote-debugging-port", "9222");
