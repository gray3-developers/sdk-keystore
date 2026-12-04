import { GrayError } from "@gray3/core";

type CryptoLike = { getRandomValues?: <T extends ArrayBufferView>(a: T) => T };

const RANDOM_HINT =
  "crypto.getRandomValues is not available. On React Native install `react-native-get-random-values` " +
  "and import it first in your app entry (before @gray3/client).";

/** Cryptographically secure random bytes; throws instead of falling back. */
export function secureRandomBytes(length: number): Uint8Array {
  const c = (globalThis as { crypto?: CryptoLike }).crypto;
  if (typeof c?.getRandomValues !== "function") {
    throw new GrayError({ code: "unsupported_capability", message: RANDOM_HINT });
  }
  const out = new Uint8Array(length);
  for (let o = 0; o < length; o += 65536) {
    c.getRandomValues(out.subarray(o, Math.min(length, o + 65536)));
  }
  return out;
}

/**
 * Verify the globals the SDK needs on every platform:
 * `crypto.getRandomValues`, `TextEncoder`, `TextDecoder`.
 */
export function assertRuntimeGlobals(): void {
  const g = globalThis as { crypto?: CryptoLike; TextEncoder?: unknown; TextDecoder?: unknown };
  if (typeof g.crypto?.getRandomValues !== "function") {
    throw new GrayError({ code: "unsupported_capability", message: RANDOM_HINT });
  }
  const missing = (["TextEncoder", "TextDecoder"] as const).filter((k) => typeof g[k] !== "function");
  if (missing.length) {
    throw new GrayError({
      code: "unsupported_capability",
      message: `${missing.join(" and ")} not available — on React Native add a polyfill (e.g. \`fast-text-encoding\`) imported before @gray3/client.`,
    });
  }
}

/** True when a global `Buffer` (Node, or the npm `buffer` polyfill) is present. */
export function hasGlobalBuffer(): boolean {
  return typeof (globalThis as { Buffer?: unknown }).Buffer === "function";
}
