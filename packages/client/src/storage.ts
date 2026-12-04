import type { ChainFamily, GrayChainId } from "@gray3/core";
import type { FamilyPaths } from "./types.js";

export type AddressTypeEntry = {
  address: string;
  type: string;
};

export type GrayWalletKind =
  | "mnemonic"
  | "private_key"
  | "watch"
  /** Native Monero Polyseed (16) or Legacy (25) — not BIP-39. */
  | "native_monero";

/** Plaintext wallet row for list/UI (no secrets). */
export type GrayWalletMeta = {
  id: string;
  label: string;
  kind: GrayWalletKind;
  paths?: FamilyPaths;
  /** Set for `native_monero` wallets. */
  seedType?: "polyseed" | "legacy";
  createdAt?: string;
  updatedAt?: string;
};

export type GrayStoredMoneroState = {
  balance: {
    total: string;
    unlocked: string;
    totalAtomic: string;
    unlockedAtomic: string;
  };
  /** Unspent outputs (“notes”) cached with the last sync. */
  outputs?: Array<{
    amount: string;
    amountAtomic: string;
    unlocked: boolean;
    accountIndex: number;
    addressIndex: number;
    height?: number;
  }>;
  activity: Array<{
    txHash: string;
    amount: string;
    amountAtomic: string;
    direction: "in" | "out" | "unknown";
    height?: number;
    timestamp?: number;
    unlocked?: boolean;
  }>;
  /** Last successfully scanned block height (checkpoint — may be mid-sync). */
  height: number;
  targetHeight: number;
  /** ISO timestamp of last successful checkpoint / sync write. */
  syncedAt: string;
};

/** Allocated Monero receive subaddress (index 0 = primary). */
export type GrayStoredSubaddress = {
  index: number;
  address: string;
  label?: string;
};

export type GrayStoredAccount = {
  id: string;
  index: number;
  label?: string;
  /** Cached Monero balance + activity after `account.monero.sync` (device-local). */
  monero?: GrayStoredMoneroState;
  /**
   * Allocated Monero subaddresses for this account (persisted).
   * Index `0` is primary; `1+` from `account.monero.createSubaddress`.
   */
  subaddresses?: GrayStoredSubaddress[];
};

/** One chain address under an HD account (or single-chain wallet). */
export type GrayStoredChain = {
  id: string;
  accountId: string;
  chainId: GrayChainId;
  /** Primary receive address (for `gram`, this is W5). */
  address: string;
  index: number;
  path: string;
  family: ChainFamily;
  label?: string;
  /**
   * Gram/TON only — both wallet contract addresses from the same key.
   * `address` mirrors `gram.w5` (default). Prefer `allAddresses` going forward.
   */
  gram?: {
    w5: string;
    v4r2: string;
  };
  /** All receive formats for this chain (BTC types, Gram w5/v4r2, …). */
  allAddresses?: AddressTypeEntry[];
};

export type GrayWalletSecret =
  | {
      kind: "mnemonic";
      mnemonic: string;
      bip39Passphrase?: string;
    }
  | {
      kind: "private_key";
      privateKey: string;
      chainId: GrayChainId;
    }
  | {
      kind: "native_monero";
      mnemonic: string;
      seedType: "polyseed" | "legacy";
      /** Polyseed quantized birthday (unix sec). */
      birthdayUnix?: number;
    }
  | { kind: "watch" };

/** Full wallet blob for persist / restore. */
export type GrayWalletSnapshot = {
  id: string;
  label: string;
  kind: GrayWalletKind;
  paths?: FamilyPaths;
  enabledChains?: GrayChainId[];
  accounts: GrayStoredAccount[];
  chains: GrayStoredChain[];
  secret: GrayWalletSecret;
  createdAt?: string;
  updatedAt?: string;
};

/**
 * Optional persistence backend (e.g. `@gray3/keystore`).
 * Structural — any object matching these methods works.
 */
export type GrayStorage = {
  listWallets(): Promise<GrayWalletMeta[]>;
  getWallet(id: string): Promise<GrayWalletSnapshot | null>;
  putWallet(snapshot: GrayWalletSnapshot): Promise<void>;
  deleteWallet(id: string): Promise<void>;
  /**
   * Wipe all wallets + secrets (keystore).
   * Encrypted keystore: same PIN as create. Plaintext (`encryption: false`): optional.
   */
  reset?(input?: { password?: string }): Promise<void>;
  /** Keystore session — GrayClient calls these; apps usually do not. */
  unlock?(password?: string): Promise<void>;
  lock?(): void;
  readonly isLocked?: boolean;
};
