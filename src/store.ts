import type {
  SecretEnvelope,
  StoredAccountMeta,
  StoredSlotMeta,
  StoredWalletMeta,
} from "./types.js";

/**
 * Persistence backend for GrayKeystore.
 * - Plaintext: wallets / slots / accounts (addresses, paths)
 * - Encrypted: secret envelopes only (mnemonic / private key)
 */
export type KeystoreStore = {
  listWallets(): Promise<StoredWalletMeta[]>;
  getWallet(id: string): Promise<StoredWalletMeta | null>;
  upsertWallet(meta: StoredWalletMeta): Promise<void>;
  deleteWallet(id: string): Promise<void>;

  listAccounts(walletId: string): Promise<StoredAccountMeta[]>;
  replaceAccounts(
    walletId: string,
    accounts: StoredAccountMeta[],
  ): Promise<void>;

  listSlots(walletId: string): Promise<StoredSlotMeta[]>;
  replaceSlots(walletId: string, slots: StoredSlotMeta[]): Promise<void>;

  getSecret(walletId: string): Promise<SecretEnvelope | null>;
  setSecret(walletId: string, envelope: SecretEnvelope): Promise<void>;
  requireSecret(walletId: string): Promise<SecretEnvelope>;

  /** Wipe all wallets, accounts, secrets, settings. */
  clearAll(): Promise<void>;

  /** Settings (password verifier, auto master key). */
  getSetting?(key: string): Promise<string | null>;
  setSetting?(key: string, value: string): Promise<void>;
  removeSetting?(key: string): Promise<void>;

  /** Persist buffered writes (web sqlite → IndexedDB). Resolves when durable. */
  flush?(): Promise<void>;
  /** Flush and release the underlying database. */
  close?(): Promise<void>;
};
