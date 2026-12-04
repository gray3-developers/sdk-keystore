import { GrayError } from "@gray3/core";
import type { PlatformRuntime } from "./runtime.js";
import { injectedMoneroTs } from "./monero-config.js";
import { importTon } from "./ton-import.js";

/** Browser / web worker / extension runtime: no Node builtins, no Node-only packages. */
export const browserRuntime: PlatformRuntime = {
  build: "browser",
  async initPolkadot() {},
  loadTon: importTon,
  async loadMoneroTs() {
    const injected = injectedMoneroTs();
    if (injected) return injected;
    throw new GrayError({
      code: "unsupported_capability",
      message:
        "Monero wallet sync in the browser needs monero-ts from your app: configureMonero({ moneroTs: await import(\"monero-ts\") })",
    });
  },
};
