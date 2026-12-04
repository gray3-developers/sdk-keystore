import { GrayError } from "@gray3/core";

/**
 * In-memory key material for an open wallet.
 * {@link KeyVault.clear} zeroizes seed / key buffers and drops the mnemonic
 * reference (JS strings cannot be wiped in place).
 */
export class KeyVault {
  private mnemonic: string | null = null;
  private bip39Passphrase = "";
  private seed: Uint8Array | null = null;
  private importedKeys = new Map<string, Uint8Array>();
  private cleared = false;

  setMnemonic(mnemonic: string, seed: Uint8Array, bip39Passphrase = ""): void {
    this.assertNotCleared();
    this.seed?.fill(0);
    this.mnemonic = mnemonic;
    this.seed = seed;
    this.bip39Passphrase = bip39Passphrase;
  }

  getMnemonic(): string {
    this.assertNotCleared();
    if (!this.mnemonic) {
      throw new GrayError({
        code: "not_found",
        message: "No mnemonic in vault",
      });
    }
    return this.mnemonic;
  }

  /** BIP-39 passphrase used to build the seed (`""` when none). */
  getBip39Passphrase(): string {
    return this.bip39Passphrase;
  }

  getSeed(): Uint8Array {
    this.assertNotCleared();
    if (!this.seed) {
      throw new GrayError({
        code: "not_found",
        message: "No HD seed in vault",
      });
    }
    return this.seed;
  }

  hasSeed(): boolean {
    return this.seed !== null;
  }

  hasMnemonic(): boolean {
    return this.mnemonic !== null;
  }

  setImportedKey(accountId: string, key: Uint8Array): void {
    this.assertNotCleared();
    this.importedKeys.set(accountId, key);
  }

  getImportedKey(accountId: string): Uint8Array {
    this.assertNotCleared();
    const key = this.importedKeys.get(accountId);
    if (!key) {
      throw new GrayError({
        code: "not_found",
        message: `No imported key for account ${accountId}`,
      });
    }
    return key;
  }

  hasImportedKey(accountId: string): boolean {
    return this.importedKeys.has(accountId);
  }

  get isCleared(): boolean {
    return this.cleared;
  }

  /** Zeroize seed + imported keys and drop the mnemonic. Irreversible for this instance. */
  clear(): void {
    this.seed?.fill(0);
    this.seed = null;
    const zeroed = new Set<Uint8Array>();
    for (const key of this.importedKeys.values()) {
      if (zeroed.has(key)) continue;
      key.fill(0);
      zeroed.add(key);
    }
    this.importedKeys.clear();
    this.mnemonic = null;
    this.bip39Passphrase = "";
    this.cleared = true;
  }

  private assertNotCleared(): void {
    if (this.cleared) {
      throw new GrayError({
        code: "unauthorized",
        message: "Wallet is locked — re-open it with client.wallets.open()",
      });
    }
  }
}

/** Mnemonic + passphrase args for derive calls on families that need the phrase. */
export function phraseArgs(
  vault: KeyVault,
  chainId: string,
): { mnemonic?: string; bip39Passphrase?: string } {
  if (chainId !== "polkadot" && chainId !== "bittensor" && chainId !== "cardano") {
    return {};
  }
  if (!vault.hasMnemonic()) return {};
  const passphrase = vault.getBip39Passphrase();
  return {
    mnemonic: vault.getMnemonic(),
    ...(passphrase ? { bip39Passphrase: passphrase } : {}),
  };
}
