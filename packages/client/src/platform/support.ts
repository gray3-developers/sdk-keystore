import { GrayError, getChain, type ChainFamily, type GrayChainId } from "@gray3/core";
import { currentPlatform, type Platform } from "./runtime.js";

/**
 * - `derive` — addresses, key import, address validation
 * - `sign` — `signPreparedTransaction` / `signMessage` where the family has them
 * - `wallet` — stateful wallet features (Monero sync / transfers via monero-ts)
 */
export type PlatformCapability = "derive" | "sign" | "wallet";

export type FamilyPlatformSupport = {
  derive: boolean;
  sign: boolean;
  wallet: boolean;
  /** What the app must provide on this platform for the capability to work. */
  requires: string[];
  note?: string;
};

const ALL: Platform[] = ["node", "browser", "react-native"];
const FULL: FamilyPlatformSupport = { derive: true, sign: true, wallet: true, requires: [] };

type Override = Partial<Record<Platform, Partial<FamilyPlatformSupport>>>;

const OVERRIDES: Partial<Record<ChainFamily, Override>> = {
  polkadot: {
    browser: {
      requires: ["WebAssembly (Chrome extensions: CSP 'wasm-unsafe-eval')"],
    },
    "react-native": { note: "Uses the @polkadot/wasm-crypto asm.js build (no WebAssembly on Hermes)." },
  },
  bittensor: {
    browser: {
      requires: ["WebAssembly (Chrome extensions: CSP 'wasm-unsafe-eval')"],
    },
    "react-native": { note: "Uses the @polkadot/wasm-crypto asm.js build (no WebAssembly on Hermes)." },
  },
  gram: {
    browser: {
      requires: ["globalThis.Buffer (npm `buffer`) for signing"],
      note: "Addresses are computed natively; @ton/core (signing) needs a global Buffer.",
    },
    "react-native": {
      sign: false,
      requires: [
        "configureTon({ core, ton }) with app-installed @ton/core + @ton/ton for signing",
        "globalThis.Buffer (npm `buffer`) set in a module imported before @ton/core",
        "Metro alias of @ton/crypto-primitives to its browser build (or install expo-crypto + react-native-fast-pbkdf2)",
      ],
      note: "Addresses are computed natively. Signing uses @ton/core, which the SDK does not bundle on React Native — install it and call configureTon().",
    },
  },
  kaspa: {
    browser: {
      sign: false,
      note: "kaspa-wasm32-sdk ships a Node-only build; addresses work, signing is Node-only.",
    },
    "react-native": {
      sign: false,
      note: "kaspa-wasm32-sdk ships a Node-only build; addresses work, signing is Node-only.",
    },
  },
  monero: {
    browser: {
      wallet: false,
      requires: ["configureMonero({ moneroTs }) with an app-bundled monero-ts for wallet sync"],
      note: "Keys, addresses and subaddresses are native. Wallet sync/transfers need monero-ts, which the app must bundle (it needs Node polyfills) and pass to configureMonero().",
    },
    "react-native": {
      wallet: false,
      note: "Keys, addresses and subaddresses are native. monero-ts needs WebAssembly + Web Workers, which Hermes lacks — wallet sync/transfers are unavailable.",
    },
  },
};

const FAMILY_KEYS: Record<ChainFamily, true> = {
  evm: true,
  tron: true,
  hedera: true,
  cosmos: true,
  kaspa: true,
  filecoin: true,
  vechain: true,
  stacks: true,
  xrpl: true,
  solana: true,
  sui: true,
  aptos: true,
  movement: true,
  near: true,
  stellar: true,
  algorand: true,
  gram: true,
  polkadot: true,
  bittensor: true,
  cardano: true,
  monero: true,
  utxo: true,
};
const FAMILIES = Object.keys(FAMILY_KEYS) as ChainFamily[];

let moneroInjected = false;
let tonInjected = false;

/** @internal Set when the app hands a monero-ts module to `configureMonero`. */
export function markMoneroInjected(): void {
  moneroInjected = true;
}

/** @internal Set when the app hands @ton modules to `configureTon`. */
export function markTonInjected(): void {
  tonInjected = true;
}

function supportFor(family: ChainFamily, platform: Platform): FamilyPlatformSupport {
  const o = OVERRIDES[family]?.[platform] ?? {};
  const s: FamilyPlatformSupport = { ...FULL, ...o, requires: [...(o.requires ?? [])] };
  if (family === "monero" && platform === "browser" && moneroInjected) s.wallet = true;
  if (family === "gram" && platform === "react-native" && tonInjected) s.sign = true;
  return s;
}

/**
 * Per-family support on a platform (default: the current one).
 * Combine with `chainSupportsLocalSign` / `chainSupportsMessageSign` for
 * family-level capabilities that are the same everywhere (e.g. UTXO has no
 * prepared-transaction signing on any platform).
 */
export function getPlatformSupport(
  platform: Platform = currentPlatform(),
): Record<ChainFamily, FamilyPlatformSupport> {
  if (!ALL.includes(platform)) {
    throw new GrayError({ code: "invalid_argument", message: `Unknown platform: ${String(platform)}` });
  }
  const out = {} as Record<ChainFamily, FamilyPlatformSupport>;
  for (const f of FAMILIES) out[f] = supportFor(f, platform);
  return out;
}

/** Whether `chainId` supports `capability` (default `derive`) on `platform`. */
export function chainSupportsPlatform(
  chainId: GrayChainId,
  platform: Platform = currentPlatform(),
  capability: PlatformCapability = "derive",
): boolean {
  const chain = getChain(chainId);
  if (!chain) return false;
  return supportFor(chain.family, platform)[capability];
}

/** @internal Throw `unsupported_capability` when a family can't do `capability` here. */
export function assertPlatformSupport(family: ChainFamily, capability: PlatformCapability): void {
  const platform = currentPlatform();
  const s = supportFor(family, platform);
  if (s[capability]) return;
  throw new GrayError({
    code: "unsupported_capability",
    message: `${family} ${capability} is not available on ${platform}${s.note ? `: ${s.note}` : ""}`,
  });
}
