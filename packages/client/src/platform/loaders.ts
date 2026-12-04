import { GrayError } from "@gray3/core";
import { platformRuntime, currentPlatform, type KaspaModule } from "./runtime.js";
import { assertPlatformSupport } from "./support.js";
import { hasGlobalBuffer } from "./globals.js";
import { injectedTon, type TonModules } from "./ton.js";

export type { TonModules };

let kaspaPromise: Promise<KaspaModule> | null = null;

/** kaspa-wasm32-sdk (Node only); other platforms throw `unsupported_capability`. */
export function loadKaspa(): Promise<KaspaModule> {
  assertPlatformSupport("kaspa", "sign");
  const load = platformRuntime().loadKaspa;
  if (!load) assertUnavailable("kaspa signing");
  kaspaPromise ??= load().catch((e: unknown) => {
    kaspaPromise = null;
    throw e;
  });
  return kaspaPromise;
}

let tonPromise: Promise<TonModules> | null = null;

/**
 * @ton/core + wallet contracts, loaded on first Gram signature (or provided
 * via `configureTon`). @ton/core uses a global `Buffer`; browsers / React
 * Native must polyfill it.
 */
export function loadTon(): Promise<TonModules> {
  assertPlatformSupport("gram", "sign");
  if (!hasGlobalBuffer()) {
    throw new GrayError({
      code: "unsupported_capability",
      message:
        "Gram signing needs a global Buffer (@ton/core). Add `import { Buffer } from \"buffer\"; globalThis.Buffer ??= Buffer;` at your app entry.",
    });
  }
  const injected = injectedTon();
  if (injected) return Promise.resolve(injected);
  const load = platformRuntime().loadTon;
  if (!load) assertUnavailable("gram signing");
  tonPromise ??= load().catch((e: unknown) => {
    tonPromise = null;
    throw e;
  });
  return tonPromise;
}

function assertUnavailable(what: string): never {
  throw new GrayError({
    code: "unsupported_capability",
    message: `${what} is not available on ${currentPlatform()}`,
  });
}
