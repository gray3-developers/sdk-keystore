import { GrayError } from "@gray3/core";
import { markMoneroInjected } from "./support.js";

type MoneroTsLike = {
  createWalletFull?: unknown;
  LibraryUtils?: { setWorkerDistPath?: (path: string) => void };
  default?: MoneroTsLike;
};

let injected: MoneroTsLike | null = null;

export type ConfigureMoneroOptions = {
  /** The `monero-ts` module (`await import("monero-ts")`), bundled by your app. */
  moneroTs: unknown;
  /** URL your app serves `monero-ts/dist/monero.worker.js` from (browser default `/monero.worker.js`). */
  workerUrl?: string;
};

/**
 * Provide monero-ts for Monero wallet sync / transfers. Required in browsers
 * (the SDK's browser build does not bundle monero-ts, which needs Node
 * polyfills); optional in Node, where it is imported on demand.
 */
export function configureMonero(options: ConfigureMoneroOptions): void {
  const raw = options?.moneroTs as MoneroTsLike | undefined;
  const mod = raw && typeof raw.createWalletFull !== "function" ? raw.default : raw;
  if (!mod || typeof mod.createWalletFull !== "function") {
    throw new GrayError({
      code: "invalid_argument",
      message: "configureMonero: moneroTs must be the monero-ts module",
    });
  }
  const g = globalThis as { window?: unknown };
  const workerUrl = options.workerUrl ?? (g.window !== undefined ? "/monero.worker.js" : undefined);
  if (workerUrl) mod.LibraryUtils?.setWorkerDistPath?.(workerUrl);
  injected = mod;
  markMoneroInjected();
}

/** @internal */
export function injectedMoneroTs(): unknown | null {
  return injected;
}
