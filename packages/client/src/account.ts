import {
  GrayError,
  listChainsByFamily,
  requireChain,
  type ChainFamily,
  type GrayChainId,
} from "@gray3/core";
import {
  signEvmTransaction,
  signMessage,
  type SignMessageOptions,
  type SignMessageResult,
} from "./signing.js";
import { signPreparedTransaction as signPrepared } from "./prepare/index.js";
import type { PreparedTx, SignedTx, TxIntent } from "./prepare/types.js";
import { deriveFromSeed } from "./derive/derive.js";
import {
  deriveMoneroSubaddress,
  moneroKeysFromSpendSecret,
  type MoneroKeys,
} from "./derive/monero.js";
import {
  MoneroWallet,
  resolveMoneroRestoreHeight,
  type MoneroBalance,
  type MoneroDaemonConnection,
  type MoneroPreparedTransfer,
  type MoneroRestoreDate,
  type MoneroSignedTransfer,
  type MoneroSyncProgress,
  type MoneroTransferItem,
} from "./monero-wallet.js";
import { ed25519 } from "@noble/curves/ed25519";
import { bytesToHex } from "./util.js";
import { isChainFamily } from "./wallet-chains.js";
import { phraseArgs, type KeyVault } from "./vault.js";
import { runInBackground } from "./background.js";
import type { FamilyPaths, WalletAccount } from "./types.js";
import type {
  AddressTypeEntry,
  GrayStoredMoneroState,
  GrayStoredSubaddress,
  GrayWalletKind,
} from "./storage.js";

/** Options for `account.monero.createSubaddress`. */
export type CreateSubaddressOptions = {
  /** Explicit index (≥1). Omit to use max(allocated)+1. Error if already allocated. */
  index?: number;
  label?: string;
};
import { resolveAllAddresses } from "./derive/all-addresses.js";
import { bitcoinTypePaths } from "./paths.js";

export type AccountMoneroSyncOptions = {
  connection: MoneroDaemonConnection;
  maxBlocks?: number;
  /**
   * Block height to start scanning from.
   * **Required** unless {@link restoreDate} is set (no silent scan-from-0).
   * Priority: `restoreHeight` → {@link restoreDate}.
   * If a higher checkpoint exists from a prior sync, resume from that instead.
   */
  restoreHeight?: number;
  /**
   * Wallet creation / first-receive date (ISO, `Date`, or unix sec/ms).
   * SDK converts to height via the daemon. Ignored when `restoreHeight` is set.
   * **Required** unless `restoreHeight` is set.
   */
  restoreDate?: MoneroRestoreDate;
  path?: string;
  password?: string;
};

export type ChainAddress = {
  chainId: GrayChainId;
  address: string;
  path: string;
  family: ChainFamily;
  /**
   * All receive formats for this chain (BTC script types, Gram `w5`/`v4r2`, or
   * `[{ address, type: "default" }]`). Always present on {@link Account.addresses}.
   */
  allAddresses: AddressTypeEntry[];
};

/** UI selection: one network, or all networks on this account. */
export type ActiveChainSelection = "all" | GrayChainId;

type ChainRow = {
  id: string;
  chainId: GrayChainId;
  address: string;
  path: string;
  family: ChainFamily;
  index: number;
  gram?: {
    w5: string;
    v4r2: string;
  };
  allAddresses?: AddressTypeEntry[];
};

/** @internal host wallet surface Account needs */
export type AccountHost = {
  readonly kind: GrayWalletKind;
  readonly vault: KeyVault;
  persist(): Promise<void>;
  /** Wallet-level custom paths (create/import). */
  paths?: () => FamilyPaths;
  /** Numeric EVM chain id of a client-registered custom chain, else `undefined`. */
  customEvmChainId?: (chainId: string) => number | undefined;
};

/**
 * One HD account (index) with many chains — or a private-key / watch account.
 * `setActiveChain` / `activeChain` are **UI-only** (what to show). They do not
 * affect signing, export, or persist.
 */
export class Account {
  readonly id: string;
  readonly index: number;
  /**
   * Monero-only helpers: sync / prepare / sign / view key / subaddress.
   * Throws if this wallet has no `"monero"` chain (client `chains` omit it).
   */
  readonly monero: AccountMonero;
  private _label?: string;

  private readonly byChain = new Map<GrayChainId, ChainRow>();
  /** UI: "all" or one chain id. Default all. */
  private activeSelection: ActiveChainSelection = "all";
  private readonly host: AccountHost;
  /** Synced Monero WASM handle after {@link AccountMonero.sync}. */
  private moneroWallet: MoneroWallet | null = null;
  /** Persisted Monero UI cache (balance + activity). */
  private moneroCache: GrayStoredMoneroState | null = null;

  /** @internal */
  constructor(input: {
    id: string;
    index: number;
    label?: string;
    chains: ChainRow[];
    host: AccountHost;
    activeChain?: ActiveChainSelection;
    monero?: GrayStoredMoneroState;
    subaddresses?: GrayStoredSubaddress[];
  }) {
    this.id = input.id;
    this.index = input.index;
    if (input.label !== undefined) this._label = input.label;
    this.host = input.host;
    for (const c of input.chains) {
      this.byChain.set(c.chainId, c);
    }
    this.activeSelection = input.activeChain ?? "all";
    if (input.monero) this.moneroCache = input.monero;
    this.monero = new AccountMonero(this, input.subaddresses);
  }

  /** @internal Persist wallet after allocating Monero subaddresses. */
  async _persistHost(): Promise<void> {
    await this.host.persist();
  }

  get label(): string | undefined {
    return this._label;
  }

  /** Rename this account (persists when storage is set). */
  renameLabel(label: string): this {
    const next = label.trim();
    if (!next) {
      throw new GrayError({
        code: "invalid_argument",
        message: "label must be non-empty",
      });
    }
    this._label = next;
    runInBackground(this.host.persist());
    return this;
  }

  /** @internal */
  _put(row: ChainRow): void {
    this.byChain.set(row.chainId, row);
  }

  /** @internal */
  _chainRows(): ChainRow[] {
    return [...this.byChain.values()];
  }

  chainIds(): GrayChainId[] {
    return [...this.byChain.keys()];
  }

  has(chainId: GrayChainId): boolean {
    return this.byChain.has(chainId);
  }

  /**
   * Receiving address.
   * Pass a chain id (`"ethereum"`) or family (`"evm"` → shared EVM address).
   * For `gram`, this is the **W5** (default) address.
   * Pass `true` as the second arg for all formats: `[{ address, type }, …]`.
   */
  address(chainOrFamily: GrayChainId | ChainFamily): string;
  address(
    chainOrFamily: GrayChainId | ChainFamily,
    allAddressTypes: true,
  ): AddressTypeEntry[];
  address(
    chainOrFamily: GrayChainId | ChainFamily,
    allAddressTypes?: boolean,
  ): string | AddressTypeEntry[] {
    const row = this.resolveRow(chainOrFamily);
    if (!allAddressTypes) return row.address;
    return this.allAddressEntries(row);
  }

  /**
   * Addresses to query for portfolio/activity on this chain.
   * Bitcoin/Litecoin → all script types; Gram → `[w5, v4r2]`; else `[primary]`.
   */
  portfolioAddresses(chainOrFamily: GrayChainId | ChainFamily): string[] {
    const row = this.resolveRow(chainOrFamily);
    return this.allAddressEntries(row).map((e) => e.address);
  }

  /** All chain addresses on this account. */
  addresses(): ChainAddress[] {
    return this._chainRows().map((c) => ({
      chainId: c.chainId,
      address: c.address,
      path: c.path,
      family: c.family,
      allAddresses: this.allAddressEntries(c),
    }));
  }

  private allAddressEntries(row: ChainRow): AddressTypeEntry[] {
    if (row.allAddresses?.length) return row.allAddresses;
    if (row.gram?.w5 && row.gram?.v4r2) {
      return [
        { address: row.gram.w5, type: "w5" },
        { address: row.gram.v4r2, type: "v4r2" },
      ];
    }
    if (row.chainId === "gram" || row.family === "gram") {
      try {
        this.assertCanSign();
        const pk = this.resolveKey(row);
        return resolveAllAddresses({
          chainId: "gram",
          index: row.index,
          primaryAddress: row.address,
          publicKey: ed25519.getPublicKey(pk.subarray(0, 32)),
        });
      } catch {
        /* watch-only */
      }
    }
    if (
      (row.chainId === "bitcoin" || row.chainId === "litecoin") &&
      this.host.kind === "mnemonic" &&
      this.host.vault.hasSeed()
    ) {
      try {
        return resolveAllAddresses({
          chainId: row.chainId,
          // Wallet account index for BIP defaults; custom bitcoin_* are absolute.
          index: this.index,
          primaryAddress: row.address,
          seed: this.host.vault.getSeed(),
          ...(row.chainId === "bitcoin" && this.host.paths
            ? { bitcoinPaths: bitcoinTypePaths(this.host.paths()) }
            : {}),
        });
      } catch {
        /* fall through */
      }
    }
    if (
      (row.chainId === "bitcoin" || row.chainId === "litecoin") &&
      this.host.vault.hasImportedKey(row.id)
    ) {
      try {
        return resolveAllAddresses({
          chainId: row.chainId,
          index: this.index,
          primaryAddress: row.address,
          privateKey: this.host.vault.getImportedKey(row.id),
          ...(row.chainId === "bitcoin" && this.host.paths
            ? { bitcoinPaths: bitcoinTypePaths(this.host.paths()) }
            : {}),
        });
      } catch {
        /* fall through */
      }
    }
    return [{ address: row.address, type: "default" }];
  }

  /**
   * Derivation path (empty for watch-only).
   * Pass chain id or family (`"evm"`).
   */
  path(chainOrFamily: GrayChainId | ChainFamily): string {
    return this.resolveRow(chainOrFamily).path;
  }

  /**
   * UI only — which network(s) to show.
   * `"all"` → every chain on this account (`chainIds()`).
   */
  setActiveChain(selection: ActiveChainSelection): this {
    if (selection !== "all") {
      this.requireRow(selection);
    }
    this.activeSelection = selection;
    return this;
  }

  /**
   * UI only.
   * - `"all"` was set → `GrayChainId[]` (same as `chainIds()`)
   * - one network was set → that `GrayChainId`
   */
  activeChain(): GrayChainId | GrayChainId[] {
    if (this.activeSelection === "all") {
      return this.chainIds();
    }
    return this.activeSelection;
  }

  /**
   * Export private key hex.
   * Use family for EVM: `exportPrivateKey("evm")` (not ethereum/base).
   * Monero: returns the **spend** key (`0x` + 64 hex). View → {@link AccountMonero.exportViewKey}.
   * Throws for watch-only.
   */
  exportPrivateKey(chainOrFamily: GrayChainId | ChainFamily): string {
    this.assertCanSign();
    const row = this.resolveRow(chainOrFamily);
    const pk = this.resolveKey(row);
    return "0x" + bytesToHex(pk);
  }

  /**
   * Sign a message. Always pass chain/family — not tied to activeChain.
   */
  async signMessage(
    message: string,
    chainOrFamily: GrayChainId | ChainFamily,
    options?: SignMessageOptions,
  ): Promise<SignMessageResult> {
    this.assertCanSign();
    const account = this.asWalletAccount(chainOrFamily);
    return signMessage({
      vault: this.host.vault,
      account,
      message,
      ...(options ? { options } : {}),
    });
  }

  /**
   * Sign a cloud-prepared tx.
   * Flow: cloud prepare → signPreparedTransaction → cloud broadcast.
   *
   * The payload is decoded and checked against this account and the prepared
   * summary before signing; pass the original `intent` to also bind it to
   * what the user asked for. Custom EVM chains sign with the account's EVM key
   * and the chain id registered on the client.
   */
  async signPreparedTransaction(
    prepared: PreparedTx,
    options?: { intent?: TxIntent },
  ): Promise<SignedTx> {
    this.assertCanSign();
    const intent = options?.intent;
    if (!this.byChain.has(prepared.chainId as GrayChainId)) {
      const customEvmChainId = this.host.customEvmChainId?.(prepared.chainId);
      if (customEvmChainId !== undefined) {
        return signPrepared({
          vault: this.host.vault,
          account: this.asWalletAccount("evm"),
          prepared,
          expectedEvmChainId: customEvmChainId,
          ...(intent ? { intent } : {}),
        });
      }
    }
    const account = this.asWalletAccount(prepared.chainId);
    return signPrepared({
      vault: this.host.vault,
      account,
      prepared,
      ...(intent ? { intent } : {}),
    });
  }

  /**
   * Low-level EVM-only unsigned tx sign (you supply nonce/gas).
   * Prefer {@link signPreparedTransaction} for app sends.
   * Other families: prepare + signPreparedTransaction (not this helper).
   */
  async signEvmTransaction(
    tx: Parameters<typeof signEvmTransaction>[0]["tx"],
    chainOrFamily: GrayChainId | ChainFamily = "evm",
  ): Promise<{ raw: string }> {
    this.assertCanSign();
    const account = this.asWalletAccount(chainOrFamily);
    if (account.family !== "evm") {
      throw new GrayError({
        code: "unsupported_capability",
        message:
          "signEvmTransaction is EVM-only — use signPreparedTransaction for other chains",
      });
    }
    return signEvmTransaction({
      vault: this.host.vault,
      account,
      tx,
    });
  }

  private assertCanSign(): void {
    if (this.host.kind === "watch") {
      throw new GrayError({
        code: "unsupported_capability",
        message: "Watch-only account cannot sign or export keys",
      });
    }
  }

  private requireRow(chainId: GrayChainId): ChainRow {
    const row = this.byChain.get(chainId);
    if (!row) {
      throw new GrayError({
        code: "not_found",
        message: `Account ${this.id} has no chain ${chainId}`,
      });
    }
    return row;
  }

  private resolveRow(chainOrFamily: GrayChainId | ChainFamily): ChainRow {
    if (isChainFamily(chainOrFamily)) {
      const row = this._chainRows().find((c) => c.family === chainOrFamily);
      if (!row) {
        throw new GrayError({
          code: "not_found",
          message: `Account ${this.id} has no ${chainOrFamily} chain`,
        });
      }
      return row;
    }
    return this.requireRow(chainOrFamily);
  }

  private asWalletAccount(
    chainOrFamily: GrayChainId | ChainFamily,
  ): WalletAccount {
    const row = this.resolveRow(chainOrFamily);
    return {
      id: row.id,
      chainId: row.chainId,
      address: row.address,
      index: row.index,
      path: row.path,
      family: row.family,
      slotId: this.id,
      ...(this._label ? { label: this._label } : {}),
    };
  }

  private resolveKey(row: ChainRow): Uint8Array {
    if (this.host.vault.hasImportedKey(row.id)) {
      return this.host.vault.getImportedKey(row.id);
    }
    if (!this.host.vault.hasSeed()) {
      throw new GrayError({
        code: "not_found",
        message: "No key material for this account",
      });
    }
    return deriveFromSeed({
      seed: this.host.vault.getSeed(),
      chainId: row.chainId,
      index: row.index,
      path: row.path,
      ...phraseArgs(this.host.vault, row.chainId),
    }).privateKey;
  }

  /** @internal */
  _assertCanSign(): void {
    this.assertCanSign();
  }

  /** @internal */
  _resolveMoneroKeys(): MoneroKeys {
    return moneroKeysFromSpendSecret(this.resolveKey(this.resolveRow("monero")));
  }

  /** @internal */
  _getMoneroWallet(): MoneroWallet | null {
    return this.moneroWallet;
  }

  /** @internal */
  _setMoneroWallet(wallet: MoneroWallet | null): void {
    this.moneroWallet = wallet;
  }

  /** @internal */
  _getMoneroCache(): GrayStoredMoneroState | null {
    return this.moneroCache;
  }

  /** @internal */
  async _setMoneroCache(cache: GrayStoredMoneroState): Promise<void> {
    this.moneroCache = cache;
    await this.host.persist();
  }
}

/**
 * `account.monero.*` — BIP-39 Monero APIs (sync / activity / send / view / subaddress).
 * Requires `"monero"` on the wallet's enabled chains.
 *
 * ```ts
 * await a.monero.sync({ connection: gray.monero.syncConnection() });
 * const bal = await a.monero.balance();
 * const txs = await a.monero.activity();
 * const prepared = await a.monero.prepareTransfer({ to, amount: "0.1" });
 * const signed = await a.monero.signTransfer(prepared);
 * ```
 */
export class AccountMonero {
  /** Allocated subs (index → address). Primary `0` is not stored here. */
  private readonly allocated = new Map<
    number,
    { address: string; label: string }
  >();

  /** @internal */
  constructor(
    private readonly account: Account,
    initialSubs?: GrayStoredSubaddress[],
  ) {
    if (initialSubs?.length) {
      for (const s of initialSubs) {
        const idx = Math.max(0, Math.floor(s.index));
        if (idx < 1 || !s.address?.trim()) continue;
        this.allocated.set(idx, {
          address: s.address.trim(),
          label: s.label?.trim() || `Subaddress ${idx}`,
        });
      }
    }
  }

  /** @internal Persisted sub list for wallet snapshots. */
  _storedSubaddresses(): GrayStoredSubaddress[] {
    return [...this.allocated.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([index, v]) => ({
        index,
        address: v.address,
        ...(v.label ? { label: v.label } : {}),
      }));
  }

  private maxAllocated(): number {
    let max = 0;
    for (const idx of this.allocated.keys()) {
      if (idx > max) max = idx;
    }
    return max;
  }

  private parseCreateOptions(
    options?: string | CreateSubaddressOptions,
  ): { index?: number; label?: string } {
    if (options === undefined) return {};
    if (typeof options === "string") return { label: options };
    return {
      ...(options.index !== undefined ? { index: options.index } : {}),
      ...(options.label !== undefined ? { label: options.label } : {}),
    };
  }

  /**
   * BIP-39 Monero helpers require `"monero"` on this wallet's enabled chains
   * (set via `GrayClient.create({ chains })`).
   */
  private assertEnabled(): void {
    if (!this.account.has("monero")) {
      throw new GrayError({
        code: "unsupported_capability",
        message:
          'Monero is not enabled on this wallet — include "monero" in GrayClient.create({ chains })',
      });
    }
  }

  /** ISO time of last persisted sync, if any. */
  get syncedAt(): string | undefined {
    this.assertEnabled();
    return this.account._getMoneroCache()?.syncedAt;
  }

  /**
   * Private **view** key (`0x` + 64 hex). Derived from the spend key.
   * Import only needs the spend key — view is reconstructed the same way.
   */
  exportViewKey(): string {
    this.assertEnabled();
    this.account._assertCanSign();
    return "0x" + bytesToHex(this.account._resolveMoneroKeys().privateViewKey);
  }

  /**
   * Receive address on Monero account `0` (Monero protocol indices).
   * - `address("monero")` / `subaddress(0)` → primary `4…` (same slot)
   * - `subaddress(1)` → first receive sub `8…` (after {@link createSubaddress})
   *
   * Index `0` is primary by Monero/Cake convention — not a separate “first sub”.
   */
  subaddress(addressIndex: number = 0): string {
    this.assertEnabled();
    this.account._assertCanSign();
    return deriveMoneroSubaddress(
      this.account._resolveMoneroKeys(),
      0,
      addressIndex,
    );
  }

  /**
   * Allocate a receive subaddress and persist it.
   * - `createSubaddress()` / `{ label }` → next index (`max+1`, starting at 1)
   * - `createSubaddress({ index: 3 })` → that index; throws if already allocated
   * - `createSubaddress("tips")` → next index with label
   */
  async createSubaddress(
    options?: string | CreateSubaddressOptions,
  ): Promise<{ index: number; label: string; address: string }> {
    this.assertEnabled();
    this.account._assertCanSign();
    const opts = this.parseCreateOptions(options);
    let index: number;
    if (opts.index !== undefined) {
      index = Math.floor(Number(opts.index));
      if (!Number.isFinite(index) || index < 1) {
        throw new GrayError({
          code: "invalid_argument",
          message: "createSubaddress index must be an integer ≥ 1 (0 is primary)",
        });
      }
      if (this.allocated.has(index)) {
        throw new GrayError({
          code: "invalid_argument",
          message: `Subaddress ${index} already exists`,
        });
      }
    } else {
      index = this.maxAllocated() + 1;
    }
    const label = opts.label?.trim() || `Subaddress ${index}`;
    const address = this.subaddress(index);
    this.allocated.set(index, { address, label });
    await this.account._persistHost();
    return { index, label, address };
  }

  /**
   * Allocate the next `count` receive subaddresses (auto indices) and persist once.
   * ```js
   * const subs = await a.monero.createSubaddresses(5);
   * const labeled = await a.monero.createSubaddresses(3, { label: "recv" });
   * ```
   */
  async createSubaddresses(
    count: number,
    options?: { label?: string },
  ): Promise<Array<{ index: number; label: string; address: string }>> {
    this.assertEnabled();
    this.account._assertCanSign();
    if (!Number.isInteger(count) || count < 1) {
      throw new GrayError({
        code: "invalid_argument",
        message: "count must be a positive integer",
      });
    }
    const out: Array<{ index: number; label: string; address: string }> = [];
    let next = this.maxAllocated() + 1;
    for (let i = 0; i < count; i++) {
      const index = next + i;
      const label = options?.label?.trim()
        ? `${options.label.trim()} ${i + 1}`
        : `Subaddress ${index}`;
      const address = this.subaddress(index);
      this.allocated.set(index, { address, label });
      out.push({ index, label, address });
    }
    await this.account._persistHost();
    return out;
  }

  /**
   * Allocated receive subaddresses (`index ≥ 1`). Primary is `address("monero")` / `subaddress(0)`.
   */
  listSubaddresses(): Array<{ index: number; label: string; address: string }> {
    this.assertEnabled();
    return [...this.allocated.entries()]
      .filter(([index]) => index >= 1)
      .sort((a, b) => a[0] - b[0])
      .map(([index, v]) => ({
        index,
        label: v.label,
        address: v.address,
      }));
  }

  /** Rename an allocated receive subaddress (`index ≥ 1`). */
  async renameSubaddressLabel(index: number, label: string): Promise<this> {
    this.assertEnabled();
    const idx = Math.floor(Number(index));
    const next = label.trim();
    if (!Number.isFinite(idx) || idx < 1) {
      throw new GrayError({
        code: "invalid_argument",
        message: "renameSubaddressLabel index must be an integer ≥ 1",
      });
    }
    if (!next) {
      throw new GrayError({
        code: "invalid_argument",
        message: "label must be non-empty",
      });
    }
    const hit = this.allocated.get(idx);
    if (!hit) {
      throw new GrayError({
        code: "not_found",
        message: `Subaddress ${idx} not created — call a.monero.createSubaddress() first`,
      });
    }
    this.allocated.set(idx, { address: hit.address, label: next });
    await this.account._persistHost();
    return this;
  }

  /**
   * Sync (keys from vault). Persists balance + activity + scan height to storage.
   * Checkpoints height during progress so a cancelled/killed sync resumes later.
   * Progress `percent` is relative to this session’s start → tip (UI restarts at 0%).
   * Then `balance` / `activity` / `prepareTransfer` / `signTransfer`.
   */
  sync(options: AccountMoneroSyncOptions): AccountMoneroSyncJob {
    this.assertEnabled();
    return new AccountMoneroSyncJob(this, options);
  }

  /**
   * Balance — live after sync, else last persisted cache.
   * Includes `outputs` (individual unspent “notes” that sum to `total`).
   */
  async balance(): Promise<MoneroBalance> {
    this.assertEnabled();
    this.account._assertCanSign();
    const live = this.account._getMoneroWallet();
    if (live) return live.getBalance();
    const cache = this.account._getMoneroCache();
    if (cache) {
      return {
        total: cache.balance.total,
        unlocked: cache.balance.unlocked,
        totalAtomic: cache.balance.totalAtomic,
        unlockedAtomic: cache.balance.unlockedAtomic,
        outputs: cache.outputs ?? [],
        synchronized: cache.height > 0 && cache.height >= cache.targetHeight,
        height: cache.height,
        targetHeight: cache.targetHeight,
      };
    }
    throw new GrayError({
      code: "invalid_argument",
      message:
        "No Monero balance — call account.monero.sync({ connection }) first",
    });
  }

  /**
   * Local Monero activity (in/out). Live after sync, else last persisted cache.
   * Cloud portfolio/activity is not available for Monero.
   */
  async activity(limit: number = 50): Promise<MoneroTransferItem[]> {
    this.assertEnabled();
    this.account._assertCanSign();
    const live = this.account._getMoneroWallet();
    if (live) return live.getTransfers(limit);
    const cache = this.account._getMoneroCache();
    if (cache) return cache.activity.slice(0, limit);
    throw new GrayError({
      code: "invalid_argument",
      message:
        "No Monero activity — call account.monero.sync({ connection }) first",
    });
  }

  /**
   * Prepare an XMR send (like Cloud `transactions.prepare` for ETH).
   * Requires a **live** {@link sync} in this session (cache alone is not enough).
   */
  async prepareTransfer(input: {
    to: string;
    amount: string;
    accountIndex?: number;
  }): Promise<MoneroPreparedTransfer> {
    this.assertEnabled();
    this.account._assertCanSign();
    return this.requireSynced().createTransfer(input);
  }

  /**
   * Sign a prepared Monero transfer (like `signPreparedTransaction` for ETH).
   */
  async signTransfer(
    prepared?: MoneroPreparedTransfer,
  ): Promise<MoneroSignedTransfer> {
    this.assertEnabled();
    this.account._assertCanSign();
    return this.requireSynced().signTransfer(prepared);
  }

  /**
   * Drop the synced WASM handle (call on logout / account switch).
   * Persisted balance/activity cache is kept.
   */
  async close(): Promise<void> {
    this.assertEnabled();
    const mw = this.account._getMoneroWallet();
    if (!mw) return;
    this.account._setMoneroWallet(null);
    await mw.close().catch(() => undefined);
  }

  /** @internal */
  attach(wallet: MoneroWallet): void {
    this.account._setMoneroWallet(wallet);
  }

  /** @internal */
  owner(): Account {
    return this.account;
  }

  private requireSynced(): MoneroWallet {
    const mw = this.account._getMoneroWallet();
    if (!mw) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "Monero not synced on this account — call account.monero.sync({ connection }) first",
      });
    }
    return mw;
  }
}

/**
 * Account-scoped Monero sync — keys from vault, keeps handle for prepare/sign.
 */
export class AccountMoneroSyncJob implements PromiseLike<{
  balance: MoneroBalance;
}> {
  private readonly progressHandlers: Array<(p: MoneroSyncProgress) => void> =
    [];
  private readonly errorHandlers: Array<(err: unknown) => void> = [];
  private readonly promise: Promise<{ balance: MoneroBalance }>;

  /** @internal */
  constructor(
    private readonly monero: AccountMonero,
    private readonly options: AccountMoneroSyncOptions,
  ) {
    this.promise = this.execute();
  }

  onProgress(handler: (progress: MoneroSyncProgress) => void): this {
    this.progressHandlers.push(handler);
    return this;
  }

  onError(handler: (error: unknown) => void): this {
    this.errorHandlers.push(handler);
    return this;
  }

  then<TResult1 = { balance: MoneroBalance }, TResult2 = never>(
    onfulfilled?:
      | ((value: { balance: MoneroBalance }) => TResult1 | PromiseLike<TResult1>)
      | null,
    onrejected?:
      | ((reason: unknown) => TResult2 | PromiseLike<TResult2>)
      | null,
  ): Promise<TResult1 | TResult2> {
    return this.promise.then(onfulfilled, onrejected);
  }

  catch<TResult = never>(
    onrejected?:
      | ((reason: unknown) => TResult | PromiseLike<TResult>)
      | null,
  ): Promise<{ balance: MoneroBalance } | TResult> {
    return this.promise.catch(onrejected);
  }

  finally(onfinally?: (() => void) | null): Promise<{ balance: MoneroBalance }> {
    return this.promise.finally(onfinally);
  }

  private async execute(): Promise<{ balance: MoneroBalance }> {
    const uri = this.options.connection?.uri?.trim();
    if (!uri) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "account.monero.sync requires connection.uri — e.g. gray.monero.syncConnection()",
      });
    }
    await this.monero.close();
    const account = this.monero.owner();
    const cache = account._getMoneroCache();
    const primaryAddress = account.address("monero");
    const privateViewKey = this.monero.exportViewKey();
    const privateSpendKey = account.exportPrivateKey("monero");
    const headers = this.options.connection.headers;
    const scanFrom = await resolveAccountMoneroScanStart({
      connection: this.options.connection,
      ...(this.options.restoreHeight !== undefined
        ? { restoreHeight: this.options.restoreHeight }
        : {}),
      ...(this.options.restoreDate !== undefined
        ? { restoreDate: this.options.restoreDate }
        : {}),
      ...(cache?.height !== undefined
        ? { checkpointHeight: cache.height }
        : {}),
    });
    const inner = await MoneroWallet.openFromKeys({
      primaryAddress,
      privateViewKey,
      privateSpendKey,
      daemonUri: uri,
      ...(headers && Object.keys(headers).length
        ? { daemonHeaders: headers }
        : {}),
      restoreHeight: scanFrom,
      ...(this.options.path !== undefined ? { path: this.options.path } : {}),
      ...(this.options.password !== undefined
        ? { password: this.options.password }
        : {}),
    });

    let lastCheckpointHeight = cache?.height ?? -1;
    let lastCheckpointAt = 0;
    let lastBalanceRefreshHeight = cache?.height ?? -1;
    const CHECKPOINT_EVERY_BLOCKS = 250;
    const CHECKPOINT_EVERY_MS = 2_000;
    const BALANCE_REFRESH_EVERY_BLOCKS = 1_000;

    const persistCheckpoint = async (
      height: number,
      targetHeight: number,
      opts: { force?: boolean; refreshWallet?: boolean } = {},
    ): Promise<void> => {
      const h = Math.max(0, Math.floor(Number(height) || 0));
      if (!opts.force) {
        if (h <= lastCheckpointHeight) return;
        const advanced = h - lastCheckpointHeight;
        const elapsed = Date.now() - lastCheckpointAt;
        if (
          advanced < CHECKPOINT_EVERY_BLOCKS &&
          elapsed < CHECKPOINT_EVERY_MS
        ) {
          return;
        }
      }
      const shouldRefresh =
        opts.refreshWallet === true ||
        h - lastBalanceRefreshHeight >= BALANCE_REFRESH_EVERY_BLOCKS;
      const prev = account._getMoneroCache();
      let balanceSlice = prev?.balance ?? {
        total: "0",
        unlocked: "0",
        totalAtomic: "0",
        unlockedAtomic: "0",
      };
      let activity = prev?.activity ?? [];
      let outputs = prev?.outputs ?? [];
      if (shouldRefresh) {
        try {
          const bal = await inner.getBalance();
          balanceSlice = {
            total: bal.total,
            unlocked: bal.unlocked,
            totalAtomic: bal.totalAtomic,
            unlockedAtomic: bal.unlockedAtomic,
          };
          outputs = bal.outputs;
          activity = await inner.getTransfers(100);
          lastBalanceRefreshHeight = h;
        } catch {
          /* keep previous balance/activity on partial refresh failure */
        }
      }
      await account._setMoneroCache({
        balance: balanceSlice,
        outputs,
        activity,
        height: h,
        targetHeight: Math.max(0, Math.floor(Number(targetHeight) || 0)),
        syncedAt: new Date().toISOString(),
      });
      lastCheckpointHeight = h;
      lastCheckpointAt = Date.now();
    };

    try {
      await inner.sync({
        restoreHeight: scanFrom,
        onProgress: (p) => {
          for (const h of this.progressHandlers) h(p);
          void persistCheckpoint(p.height, p.targetHeight).catch(() => {
            /* best-effort mid-sync checkpoint */
          });
        },
        ...(this.options.maxBlocks !== undefined
          ? { maxBlocks: this.options.maxBlocks }
          : {}),
      });
      const balance = await inner.getBalance();
      const activity = await inner.getTransfers(100);
      this.monero.attach(inner);
      await account._setMoneroCache({
        balance: {
          total: balance.total,
          unlocked: balance.unlocked,
          totalAtomic: balance.totalAtomic,
          unlockedAtomic: balance.unlockedAtomic,
        },
        outputs: balance.outputs,
        activity,
        height: balance.height,
        targetHeight: balance.targetHeight,
        syncedAt: new Date().toISOString(),
      });
      lastCheckpointHeight = balance.height;
      return { balance };
    } catch (err) {
      const partial = inner.getSyncProgress();
      if (partial.height > 0) {
        await persistCheckpoint(partial.height, partial.targetHeight, {
          force: true,
          refreshWallet: true,
        }).catch(() => undefined);
      }
      await inner.close().catch(() => undefined);
      for (const h of this.errorHandlers) {
        try {
          h(err);
        } catch {
          /* ignore */
        }
      }
      throw err;
    }
  }
}

/**
 * Resolve where this sync session should start scanning.
 *
 * **Requires** `restoreHeight` or `restoreDate` (BIP-39 and native).
 * Priority: `restoreHeight` → `restoreDate`.
 * If an explicit height/date is set and a checkpoint exists, resume from
 * `max(resolved, checkpoint)` so a later sync does not rescan older blocks.
 */
export async function resolveAccountMoneroScanStart(input: {
  connection: MoneroDaemonConnection;
  restoreHeight?: number;
  restoreDate?: MoneroRestoreDate;
  checkpointHeight?: number;
}): Promise<number> {
  if (
    input.restoreHeight === undefined &&
    input.restoreDate === undefined
  ) {
    throw new GrayError({
      code: "invalid_argument",
      message:
        "account.monero.sync requires restoreHeight or restoreDate (block height to scan from, or a birthday/first-receive date)",
    });
  }
  let resolved: number;
  if (input.restoreHeight !== undefined) {
    const h = Math.floor(Number(input.restoreHeight));
    if (!Number.isFinite(h) || h < 0) {
      throw new GrayError({
        code: "invalid_argument",
        message: "restoreHeight must be a non-negative integer",
      });
    }
    resolved = h;
  } else {
    const fromDate = await resolveMoneroRestoreHeight({
      connection: input.connection,
      restoreDate: input.restoreDate!,
    });
    if (fromDate === undefined) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "account.monero.sync could not resolve scan height from restoreDate",
      });
    }
    resolved = fromDate;
  }
  const checkpoint = Math.floor(Number(input.checkpointHeight ?? 0));
  if (Number.isFinite(checkpoint) && checkpoint > resolved) return checkpoint;
  return resolved;
}

/**
 * Chains covered by a family import/watch (EVM → all EVM ids).
 * When `allowlist` is set, results are intersected with it (client init chains).
 */
export function chainsForFamilyImport(
  family: ChainFamily,
  chainId?: GrayChainId,
  allowlist?: readonly GrayChainId[],
): GrayChainId[] {
  let ids: GrayChainId[];
  if (family === "evm") {
    // chainId ignored — one address covers every EVM network
    ids = listChainsByFamily("evm").map((e) => e.id as GrayChainId);
  } else {
    if (!chainId) {
      throw new GrayError({
        code: "invalid_argument",
        message: `family "${family}" requires chainId (e.g. ${
          family === "utxo" ? "bitcoin" : family
        })`,
      });
    }
    requireChain(chainId);
    if (requireChain(chainId).family !== family) {
      throw new GrayError({
        code: "invalid_argument",
        message: `chainId ${chainId} is not family ${family}`,
      });
    }
    ids = [chainId];
  }

  if (allowlist?.length) {
    const set = new Set(allowlist);
    ids = ids.filter((id) => set.has(id));
    if (!ids.length) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          family === "evm"
            ? "No EVM chains in client chains allowlist"
            : `chainId ${chainId} is not in client chains allowlist`,
      });
    }
  }
  return ids;
}

/** Representative chain for deriving address from a raw key in a family. */
export function deriveChainIdForFamily(
  family: ChainFamily,
  chainId?: GrayChainId,
  allowlist?: readonly GrayChainId[],
): GrayChainId {
  const ids = chainsForFamilyImport(family, chainId, allowlist);
  return ids[0]!;
}
