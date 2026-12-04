import type { PlatformRuntime } from "./runtime.js";

/** React Native (Hermes) runtime: no WebAssembly, so polkadot uses asm.js. */
export const nativeRuntime: PlatformRuntime = {
  build: "react-native",
  async initPolkadot() {
    // Must run before cryptoWaitReady(): the shared bridge then reuses the asm.js instance.
    const { initWasm } = await import("@polkadot/wasm-crypto/initOnlyAsm");
    await initWasm();
  },
};
