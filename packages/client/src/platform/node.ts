import { createRequire } from "node:module";
import type { KaspaModule, PlatformRuntime } from "./runtime.js";
import { injectedMoneroTs } from "./monero-config.js";
import { startMoneroDaemonHeaderProxy } from "./node-monero-proxy.js";
import { importTon } from "./ton-import.js";

/** Node.js runtime: CJS/WASM packages load through `require` / dynamic `import()`. */
export const nodeRuntime: PlatformRuntime = {
  build: "node",
  async initPolkadot() {},
  loadTon: importTon,
  async loadKaspa() {
    return createRequire(import.meta.url)("kaspa-wasm32-sdk") as KaspaModule;
  },
  async loadMoneroTs() {
    const injected = injectedMoneroTs();
    if (injected) return injected;
    const mod = (await import("monero-ts")) as { createWalletFull?: unknown; default?: unknown };
    return typeof mod.createWalletFull === "function" ? mod : (mod.default ?? mod);
  },
  async startMoneroProxy({ upstream, headers }) {
    const proxy = await startMoneroDaemonHeaderProxy({ upstreamUri: upstream, headers });
    return { uri: proxy.uri, username: proxy.username, password: proxy.password, close: proxy.close };
  },
};
