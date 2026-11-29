const { contextBridge: N_bridge, ipcRenderer: N_renderer } = require("electron");
N_bridge.exposeInMainWorld("api", { ping: () => N_renderer.invoke("ping") });
