import { GrayError } from "@gray3/core";
import type { TonModules } from "./ton.js";

/** JavaScript runtime the SDK is executing in. */
export type Platform = "node" | "browser" | "react-native";

/** Build-specific loaders, installed by the package entry point (`index*.ts`). */
export interface PlatformRuntime {
  /** Entry point that installed this runtime (from package `exports` conditions). */
  readonly build: Platform;
  /** Initialise @polkadot/wasm-crypto (WASM, or asm.js where WebAssembly is missing). */
  initPolkadot(): Promise<void>;
  /** kaspa-wasm32-sdk (Node build only). */
  loadKaspa?(): Promise<KaspaModule>;
  /** monero-ts module. Browser builds only have it after `configureMonero({ moneroTs })`. */
  loadMoneroTs?(): Promise<unknown>;
  /** Local digest-auth proxy for monero-ts daemon headers (Node only). */
  startMoneroProxy?(input: MoneroProxyInput): Promise<MoneroProxyHandle>;
  /** @ton/core + wallet contracts (Node / browser; React Native uses `configureTon`). */
  loadTon?(): Promise<TonModules>;
}

export type KaspaModule = {
  PrivateKey: new (hex: string) => unknown;
  Transaction: { deserializeFromSafeJSON: (json: string) => unknown };
  signTransaction: (
    tx: unknown,
    keys: unknown[],
    verify: boolean,
  ) => { serializeToSafeJSON: () => string };
  signMessage: (v: { message: string; privateKey: string }) => string;
};

export type MoneroProxyInput = {
  upstream: string;
  headers: Record<string, string>;
};

export type MoneroProxyHandle = {
  uri: string;
  username: string;
  password: string;
  close(): Promise<void>;
};

let installed: PlatformRuntime | null = null;

/** @internal Called once by the entry point. */
export function installPlatformRuntime(runtime: PlatformRuntime): void {
  installed = runtime;
}

/** @internal */
export function platformRuntime(): PlatformRuntime {
  if (!installed) {
    throw new GrayError({
      code: "invalid_argument",
      message:
        "@gray3/client platform runtime missing — import from \"@gray3/client\" (not a deep dist path)",
    });
  }
  return installed;
}

type GlobalLike = {
  navigator?: { product?: string };
  window?: unknown;
  document?: unknown;
  process?: { versions?: { node?: string } };
};

/**
 * Detect the runtime: React Native (`navigator.product === "ReactNative"`),
 * a browser / web worker / extension (`window` + `document`, or `self` without
 * Node), otherwise Node.js (also Bun / Deno with Node compatibility).
 */
export function detectPlatform(): Platform {
  const g = globalThis as GlobalLike & { self?: unknown; importScripts?: unknown };
  if (g.navigator?.product === "ReactNative") return "react-native";
  if (typeof g.window !== "undefined" && typeof g.document !== "undefined") return "browser";
  if (typeof g.process?.versions?.node === "string") return "node";
  if (typeof g.importScripts === "function" || typeof g.self !== "undefined") return "browser";
  return "node";
}

/**
 * Platform used for support checks: React Native when detected, otherwise the
 * installed build (`node` / `browser`), falling back to detection.
 */
export function currentPlatform(): Platform {
  const detected = detectPlatform();
  if (detected === "react-native") return detected;
  if (!installed || installed.build === "react-native") return detected;
  return installed.build;
}
