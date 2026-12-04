import { GrayError } from "@gray3/core";
import type { GrayStorage } from "./storage.js";
import {
  MoneroWallet,
  type MoneroSeedType,
} from "./monero-wallet.js";
import type { GrayChainId } from "@gray3/core";
import {
  findMnemonicInSnapshots,
  findSnapshotAddressConflicts,
  loadWalletSnapshots,
  throwDuplicate,
  type DuplicatePolicy,
  type OpenedWallet,
} from "./duplicates.js";

/** Options for `client.wallets.monero.create`. */
export type CreateMoneroWalletOptions = {
  label?: string;
  /** @default "polyseed" */
  seedType?: MoneroSeedType;
  /** Keystore PIN when storage is encrypted. */
  password?: string;
  id?: string;
};

/** Options for `client.wallets.monero.restore`. */
export type RestoreMoneroWalletOptions = {
  mnemonic: string;
  label?: string;
  /** Override auto-detect (must match word count). */
  seedType?: MoneroSeedType;
  /** Keystore PIN when storage is encrypted. */
  password?: string;
  id?: string;
};

/** @internal Host surface used by {@link WalletsMonero}. */
export type WalletsMoneroHost = {
  assertMoneroEnabled(): void;
  unlock(password?: string): Promise<void>;
  storage: GrayStorage | null;
  memory: Map<string, OpenedWallet>;
  remember(wallet: OpenedWallet): void;
  duplicatePolicy: DuplicatePolicy;
  assertAddressFree(
    walletId: string,
    address: string,
    chainIds: readonly GrayChainId[],
  ): void;
};

/**
 * Native Monero wallets (Polyseed 16 / Legacy 25) on shared Gray storage.
 *
 * Only available when `"monero"` is in `GrayClient.create({ chains })`
 * (or chains omitted = all Gray chains).
 *
 * ```js
 * const poly = await client.wallets.monero.create({ label: "XMR", password: pin });
 * const again = await client.wallets.monero.restore({ mnemonic: "…", password: pin });
 * ```
 */
export class WalletsMonero {
  /** @internal */
  constructor(private readonly host: WalletsMoneroHost) {}

  /**
   * Create a native Monero wallet (default Polyseed 16 words).
   * Persists to the same keystore as BIP-39 `wallets.create`.
   */
  async create(
    options: CreateMoneroWalletOptions = {},
  ): Promise<MoneroWallet> {
    this.host.assertMoneroEnabled();
    await this.host.unlock(options.password);
    const wallet = await MoneroWallet.openNative({
      ...(options.label !== undefined ? { label: options.label } : {}),
      ...(options.seedType !== undefined ? { seedType: options.seedType } : {}),
      ...(options.id !== undefined ? { id: options.id } : {}),
      storage: this.host.storage,
    });
    this.host.remember(wallet);
    return wallet;
  }

  /**
   * Restore from a Polyseed (16) or Legacy (25) mnemonic.
   * Seed type auto-detected by word count unless `seedType` is set.
   */
  async restore(
    options: RestoreMoneroWalletOptions,
  ): Promise<MoneroWallet> {
    this.host.assertMoneroEnabled();
    await this.host.unlock(options.password);
    const snaps = await loadWalletSnapshots({
      storage: this.host.storage,
      memory: this.host.memory,
    });
    if (this.host.duplicatePolicy === "strict") {
      const hit = findMnemonicInSnapshots(snaps, options.mnemonic);
      if (hit) throwDuplicate("Mnemonic", hit);
    }
    const wallet = await MoneroWallet.openNative({
      mnemonic: options.mnemonic,
      ...(options.label !== undefined ? { label: options.label } : {}),
      ...(options.seedType !== undefined ? { seedType: options.seedType } : {}),
      ...(options.id !== undefined ? { id: options.id } : {}),
      storage: this.host.storage,
    });
    if (this.host.duplicatePolicy !== "none") {
      const hit = findSnapshotAddressConflicts(snaps, wallet.toSnapshot());
      if (hit) {
        if (this.host.storage) {
          await this.host.storage.deleteWallet(wallet.id).catch(() => undefined);
        }
        throwDuplicate("Address", hit);
      }
    }
    this.host.remember(wallet);
    return wallet;
  }
}

/** Shared Monero-disabled error for client / BIP-39 account surfaces. */
export function throwMoneroDisabled(): never {
  throw new GrayError({
    code: "unsupported_capability",
    message:
      'Monero is not enabled on this client — include "monero" in GrayClient.create({ chains })',
  });
}
