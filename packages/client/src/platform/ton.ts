import { GrayError } from "@gray3/core";
import { markTonInjected } from "./support.js";

/** @ton/core + the two wallet contracts Gram signing uses. */
export type TonModules = {
  core: typeof import("@ton/core");
  WalletContractV4: typeof import("@ton/ton/dist/wallets/v4/WalletContractV4.js").WalletContractV4;
  WalletContractV5R1: typeof import("@ton/ton/dist/wallets/v5r1/WalletContractV5R1.js").WalletContractV5R1;
};

/** CJS modules imported from ESM: named exports may only exist on `default`. */
export function cjsInterop<T extends object>(mod: T, key: keyof T): T {
  if (key in mod && (mod as Record<PropertyKey, unknown>)[key as PropertyKey] !== undefined) return mod;
  return ((mod as { default?: T }).default ?? mod) as T;
}

let injected: TonModules | null = null;

export type ConfigureTonOptions = {
  /** `await import("@ton/core")` */
  core: unknown;
  /** `await import("@ton/ton")` (needs `WalletContractV4` and `WalletContractV5R1`). */
  ton: unknown;
};

/**
 * Provide @ton/core + @ton/ton for Gram (TON) transaction signing. Required on
 * React Native, where the SDK does not bundle them (their React Native build
 * needs native modules); optional elsewhere. Addresses never need this.
 */
export function configureTon(options: ConfigureTonOptions): void {
  type Wallets = Pick<TonModules, "WalletContractV4" | "WalletContractV5R1">;
  const isObject = (v: unknown): v is object => typeof v === "object" && v !== null;
  const core = isObject(options?.core) ? cjsInterop(options.core as TonModules["core"], "Cell") : null;
  const ton = isObject(options?.ton) ? cjsInterop(options.ton as Wallets, "WalletContractV4") : null;
  if (
    !core ||
    typeof core.beginCell !== "function" ||
    !ton ||
    typeof ton.WalletContractV4?.create !== "function" ||
    typeof ton.WalletContractV5R1?.create !== "function"
  ) {
    throw new GrayError({
      code: "invalid_argument",
      message: "configureTon: pass { core: @ton/core module, ton: @ton/ton module }",
    });
  }
  injected = { core, WalletContractV4: ton.WalletContractV4, WalletContractV5R1: ton.WalletContractV5R1 };
  markTonInjected();
}

/** @internal */
export function injectedTon(): TonModules | null {
  return injected;
}
