import type { ChainFamily, GrayChainId } from "@gray3/core";

export type MnemonicStrength = 128 | 160 | 192 | 224 | 256;

export const WORD_COUNT_TO_STRENGTH: Record<
  12 | 15 | 18 | 21 | 24,
  MnemonicStrength
> = {
  12: 128,
  15: 160,
  18: 192,
  21: 224,
  24: 256,
};

/** Per-chain row shape used by signing helpers. */
export type WalletAccount = {
  id: string;
  chainId: GrayChainId;
  address: string;
  index: number;
  path: string;
  family: ChainFamily;
  label?: string;
  slotId?: string;
};

/**
 * Bitcoin address-type path keys (wallet-level, create/import only).
 *
 * - `bitcoin` / `bitcoin_native` → native SegWit (`bc1q…`, BIP84). Primary row.
 * - `bitcoin_nested` → nested SegWit (`3…`, BIP49)
 * - `bitcoin_legacy` → legacy (`1…`, BIP44)
 * - `bitcoin_taproot` → taproot (`bc1p…`, BIP86)
 */
export type BitcoinPathKey =
  | "bitcoin"
  | "bitcoin_native"
  | "bitcoin_nested"
  | "bitcoin_legacy"
  | "bitcoin_taproot";

/**
 * Explicit path-group keys for `create` / `importMnemonic` `paths`.
 * Kept as a const tuple so IDEs autocomplete every key (no CHAIN_ENTRIES Extract).
 *
 * - `evm` — whole EVM family (not ethereum/base/…)
 * - bitcoin / bitcoin_* — BTC address types
 * - other entries — one key per non-EVM chain
 */
export const FAMILY_PATH_KEYS = [
  "evm",
  "bitcoin",
  "bitcoin_native",
  "bitcoin_nested",
  "bitcoin_legacy",
  "bitcoin_taproot",
  "aptos",
  "movement",
  "solana",
  "sui",
  "tron",
  "bitcoincash",
  "dash",
  "digibyte",
  "dogecoin",
  "ecash",
  "litecoin",
  "ravencoin",
  "zcash",
  "near",
  "stellar",
  "hedera",
  "gram",
  "polkadot",
  "bittensor",
  "cosmos",
  "algorand",
  "kaspa",
  "filecoin",
  "vechain",
  "stacks",
  "cardano",
  "xrpl",
  "monero",
  "solana-devnet",
  "sui-testnet",
  "aptos-testnet",
  "tron-nile",
  "movement-testnet",
] as const;

export type FamilyPathKey = (typeof FAMILY_PATH_KEYS)[number];

/** Custom HD paths — create/import only. Autocomplete = {@link FAMILY_PATH_KEYS}. */
export type FamilyPaths = {
  [K in FamilyPathKey]?: string;
};

export type AddAccountOptions = {
  index?: number;
  label?: string;
  id?: string;
};

export type AddAccountsOptions = Omit<AddAccountOptions, "index" | "id"> & {
  count: number;
  startIndex?: number;
};

export type CreateWalletOptions = {
  wordCount?: 12 | 15 | 18 | 21 | 24;
  strength?: MnemonicStrength;
  /** BIP-39 extension passphrase (“25th word”) — changes seed/addresses. */
  bip39Passphrase?: string;
  label?: string;
  /**
   * Custom HD paths — **only at create**.
   * Keys: `evm`, `solana`, `bitcoin` / `bitcoin_*`, … — never `ethereum` / `base`.
   */
  paths?: FamilyPaths;
  /** How many HD accounts to create on start. @default 1 */
  accounts?: number;
  /**
   * Keystore PIN — same as `GrayKeystore.create({ password })`.
   * Required when storage is encrypted and locked. Ignored without storage.
   */
  password?: string;
};

export type ImportMnemonicOptions = {
  mnemonic: string;
  /** BIP-39 extension passphrase (“25th word”) — must match original wallet. */
  bip39Passphrase?: string;
  label?: string;
  paths?: FamilyPaths;
  accounts?: number;
  id?: string;
  /** Keystore PIN when storage is encrypted. Ignored without storage. */
  password?: string;
};

export type ImportPrivateKeyOptions = {
  privateKey: string;
  /**
   * Chain family — use `"evm"` for all EVM networks (not ethereum/base).
   * When not `"evm"`, pass `chainId` too (solana, tron, bitcoin, …).
   */
  family: ChainFamily;
  /** Required when `family !== "evm"`. Ignored for `"evm"`. */
  chainId?: GrayChainId;
  label?: string;
  id?: string;
  /** Keystore PIN when storage is encrypted. Ignored without storage. */
  password?: string;
};
