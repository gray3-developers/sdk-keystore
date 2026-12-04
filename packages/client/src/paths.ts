import {
  GRAY_CHAIN_IDS,
  GrayError,
  isGrayChainId,
  listChains,
  requireChain,
  type GrayChainId,
} from "@gray3/core";
import { defaultPath } from "./derive/derive.js";
import type { BitcoinPathKey, FamilyPaths } from "./types.js";

/** One row from {@link listDerivationPaths} — usable as a `paths` key. */
export type DerivationPathEntry = {
  /** Key for `create({ paths: { [key]: path } })` */
  key: string;
  path: string;
  family: string;
  /** Catalog chain this path belongs to (bitcoin for all bitcoin_* keys). */
  chainId?: GrayChainId;
  /** Set for Bitcoin type slots. */
  addressType?:
    | "native_segwit"
    | "nested_segwit"
    | "legacy"
    | "taproot";
};

/** Default Bitcoin type paths (index 0 = Account 1). */
export function defaultBitcoinDerivationPaths(index = 0): DerivationPathEntry[] {
  return [
    {
      key: "bitcoin",
      path: `m/84'/0'/0'/0/${index}`,
      family: "utxo",
      chainId: "bitcoin",
      addressType: "native_segwit",
    },
    {
      key: "bitcoin_native",
      path: `m/84'/0'/0'/0/${index}`,
      family: "utxo",
      chainId: "bitcoin",
      addressType: "native_segwit",
    },
    {
      key: "bitcoin_nested",
      path: `m/49'/0'/0'/0/${index}`,
      family: "utxo",
      chainId: "bitcoin",
      addressType: "nested_segwit",
    },
    {
      key: "bitcoin_legacy",
      path: `m/44'/0'/0'/0/${index}`,
      family: "utxo",
      chainId: "bitcoin",
      addressType: "legacy",
    },
    {
      key: "bitcoin_taproot",
      path: `m/86'/0'/0'/0/${index}`,
      family: "utxo",
      chainId: "bitcoin",
      addressType: "taproot",
    },
  ];
}

/**
 * Default HD derivation paths for create/import UI.
 *
 * - One `evm` row for the whole EVM family (not ethereum/base/…)
 * - One row per non-EVM chain id (`solana`, `litecoin`, …)
 * - Bitcoin expands to slot keys: `bitcoin`, `bitcoin_native`,
 *   `bitcoin_nested`, `bitcoin_legacy`, `bitcoin_taproot`
 *
 * @example
 * listDerivationPaths()
 * // → [{ key: "evm", path: "m/44'/60'/0'/0/0", … }, { key: "bitcoin", … }, …]
 *
 * client.chains.derivationPaths() // same, filtered to enabled chains
 */
export function listDerivationPaths(options?: {
  index?: number;
  /** Limit to these Gray chain ids. Omit = full catalog. */
  chains?: readonly GrayChainId[];
}): DerivationPathEntry[] {
  const index = options?.index ?? 0;
  const allow = options?.chains?.length
    ? new Set(options.chains)
    : new Set(GRAY_CHAIN_IDS);

  const out: DerivationPathEntry[] = [];
  let sawEvm = false;
  let sawBitcoin = false;

  for (const entry of listChains()) {
    if (!allow.has(entry.id as GrayChainId)) continue;
    const chainId = entry.id as GrayChainId;

    if (entry.family === "evm") {
      if (sawEvm) continue;
      sawEvm = true;
      out.push({
        key: "evm",
        path: defaultPath("ethereum", index),
        family: "evm",
        chainId: "ethereum",
      });
      continue;
    }

    if (chainId === "bitcoin") {
      if (sawBitcoin) continue;
      sawBitcoin = true;
      out.push(...defaultBitcoinDerivationPaths(index));
      continue;
    }

    out.push({
      key: chainId,
      path: defaultPath(chainId, index),
      family: entry.family,
      chainId,
    });
  }

  return out;
}

/**
 * Flatten {@link listDerivationPaths} into a `paths`-shaped object
 * (ready to pass into `wallets.create` / show in a form).
 */
export function defaultFamilyPaths(options?: {
  index?: number;
  chains?: readonly GrayChainId[];
}): FamilyPaths {
  const paths: FamilyPaths = {};
  for (const row of listDerivationPaths(options)) {
    (paths as Record<string, string>)[row.key] = row.path;
  }
  return paths;
}

/** Extra path keys that are not Gray chain ids. */
export const BITCOIN_PATH_KEYS = [
  "bitcoin_native",
  "bitcoin_nested",
  "bitcoin_legacy",
  "bitcoin_taproot",
] as const satisfies readonly BitcoinPathKey[];

const BITCOIN_PATH_KEY_SET = new Set<string>([
  "bitcoin",
  ...BITCOIN_PATH_KEYS,
]);

/**
 * Validate create/import `paths`.
 * - `evm` ok (whole EVM family)
 * - per-chain ids ok (`bitcoin`, `litecoin`, `solana`, …)
 * - Bitcoin type slots ok (`bitcoin_native`, `bitcoin_nested`, …)
 * - reject `utxo` and individual EVM chain ids (`ethereum`, `base`, …)
 */
export function assertValidFamilyPaths(paths: FamilyPaths): void {
  for (const key of Object.keys(paths)) {
    if (key === "evm") continue;

    if (key === "utxo") {
      throw new GrayError({
        code: "invalid_argument",
        message:
          'paths.utxo is not allowed — use per-coin keys (bitcoin, litecoin, …) because paths differ',
      });
    }

    if (BITCOIN_PATH_KEY_SET.has(key)) continue;

    if (!isGrayChainId(key)) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Unknown paths key: ${key}`,
      });
    }

    if (requireChain(key).family === "evm") {
      throw new GrayError({
        code: "invalid_argument",
        message: `Use paths.evm for all EVM chains — not paths.${key}`,
      });
    }
  }
}

/**
 * Primary Bitcoin path (native SegWit).
 * `bitcoin_native` wins over `bitcoin` when both are set.
 */
export function bitcoinNativePath(paths: FamilyPaths): string | undefined {
  const native = paths.bitcoin_native?.trim() || paths.bitcoin?.trim();
  return native || undefined;
}

/** Per-type Bitcoin HD path overrides for `address("bitcoin", true)`. */
export function bitcoinTypePaths(paths: FamilyPaths): {
  native?: string;
  nested?: string;
  legacy?: string;
  taproot?: string;
} {
  const native = bitcoinNativePath(paths);
  const nested = paths.bitcoin_nested?.trim();
  const legacy = paths.bitcoin_legacy?.trim();
  const taproot = paths.bitcoin_taproot?.trim();
  return {
    ...(native ? { native } : {}),
    ...(nested ? { nested } : {}),
    ...(legacy ? { legacy } : {}),
    ...(taproot ? { taproot } : {}),
  };
}

/** Custom path for this chain, if any. */
export function customPathForChain(
  paths: FamilyPaths,
  chainId: GrayChainId,
): string | undefined {
  const family = requireChain(chainId).family;
  if (family === "evm") {
    return paths.evm;
  }
  if (chainId === "bitcoin") {
    return bitcoinNativePath(paths);
  }
  return (paths as Record<string, string | undefined>)[chainId];
}

/** True if this chain was given a wallet-level custom path (Account 0 only). */
export function chainHasCustomPath(
  paths: FamilyPaths,
  chainId: GrayChainId,
): boolean {
  return Boolean(customPathForChain(paths, chainId));
}
