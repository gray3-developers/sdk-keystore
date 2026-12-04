import type { ChainFamily, GrayChainId, CustomChainDefinition } from "@gray3/core";
import type { GrayStorage, GrayWalletMeta, GrayWalletSnapshot } from "./storage.js";
import {
  Wallet,
  type ImportEvmKeystoreOptions,
  type WatchWalletOptions,
} from "./wallet.js";
import type {
  CreateWalletOptions,
  ImportMnemonicOptions,
  ImportPrivateKeyOptions,
} from "./types.js";
import {
  findAddressInSnapshots,
  findMnemonicInSnapshots,
  findMnemonicsInSnapshots,
  findPrivateKeyInSnapshots,
  findPrivateKeysInSnapshots,
  findSnapshotAddressConflicts,
  loadWalletSnapshots,
  searchAddressesInSnapshots,
  targetChainsForImport,
  throwDuplicate,
  type AddressMatch,
  type DuplicatePolicy,
  type OpenedWallet,
  type WalletDuplicate,
} from "./duplicates.js";
import { GrayError } from "@gray3/core";
import { normalizeAddress } from "./address.js";
import {
  detectAddress as detectAddressFn,
  detectPrivateKey as detectPrivateKeyFn,
  type DetectAddressResult,
  type DetectPrivateKeyResult,
} from "./detect.js";
import { ChainsManager, type ChainSummary } from "./chains-manager.js";
import { MoneroWallet } from "./monero-wallet.js";
import { ensurePolkadotCrypto } from "./derive/derive.js";
import { assertRuntimeGlobals } from "./platform/globals.js";
import {
  WalletsMonero,
  throwMoneroDisabled,
  type CreateMoneroWalletOptions,
  type RestoreMoneroWalletOptions,
} from "./wallets-monero.js";

export type { WalletDuplicate, AddressMatch, OpenedWallet, DuplicatePolicy };
export type { CreateMoneroWalletOptions, RestoreMoneroWalletOptions };

export type GrayCreateOptions = {
  /** Optional `@gray3/keystore` (or any GrayStorage). */
  storage?: GrayStorage;
  /**
   * Gray chain allowlist.
   * Omit → every Gray **mainnet** (testnets must be listed explicitly).
   * When set → create / import / detect / watch
   * are limited to these ids. New catalog chains do **not** expand wallets
   * already persisted with their own `enabledChains`.
   * Does **not** change `paths` autocomplete (always full path-group keys).
   */
  chains?: GrayChainId[];
  /**
   * Custom chains to register at init.
   * Custom chains are auto-enabled. Only EVM custom chains are supported.
   */
  customChains?: CustomChainDefinition[];
  /**
   * Duplicate import policy.
   *
   * - `"strict"` (default) — same mnemonic/seed, private key, or address → error
   * - `"address"` — same BIP-39 phrase allowed again (e.g. different custom paths);
   *   still errors when a receive address already exists (PK / watch / keystore /
   *   overlapping mnemonic paths / later `addAccount`)
   * - `"none"` — no automatic duplicate checks
   */
  duplicates?: DuplicatePolicy;
};

/**
 * Unlock storage before secret read/write — no-op without keystore unlock.
 * A supplied password is always checked, even when the session is already
 * unlocked (keystore `unlock` verifies it in constant time).
 */
async function ensureStorageUnlocked(
  storage: GrayStorage | null,
  password?: string,
): Promise<void> {
  if (!storage || typeof storage.unlock !== "function") return;
  if (storage.isLocked === false && password === undefined) return;
  await storage.unlock(password);
}

/**
 * Wallet manager — create / import / open / list.
 * When storage is an encrypted keystore, pass `password` on secret ops.
 *
 * Native Monero (Polyseed / Legacy): {@link Wallets.monero} — only when
 * `"monero"` is in the client chain allowlist.
 */
export class Wallets {
  private readonly memory = new Map<string, OpenedWallet>();
  /** Native Monero create / restore (same storage as BIP-39). */
  readonly monero: WalletsMonero;
  private readonly duplicatePolicy: DuplicatePolicy;

  /** @internal */
  constructor(
    private readonly storage: GrayStorage | null,
    /** Client chains manager. */
    private readonly chainsManager: ChainsManager,
    duplicatePolicy: DuplicatePolicy = "strict",
  ) {
    this.duplicatePolicy = duplicatePolicy;
    const self = this;
    this.monero = new WalletsMonero({
      assertMoneroEnabled: () => self.assertMoneroEnabled(),
      unlock: (password) => ensureStorageUnlocked(self.storage, password),
      get storage() {
        return self.storage;
      },
      get memory() {
        return self.memory;
      },
      remember: (wallet) => {
        self.memory.set(wallet.id, wallet);
        self.unindexWallet(wallet.id);
        self.indexSnapshot(wallet.toSnapshot());
      },
      get duplicatePolicy() {
        return self.duplicatePolicy;
      },
      assertAddressFree: (walletId, address, chainIds) =>
        self.assertAddressFree(walletId, address, chainIds),
    });
  }

  /** Resolved Gray chain ids for wallet operations. */
  private get chains(): readonly GrayChainId[] {
    return this.chainsManager.grayIds;
  }

  /** @internal */
  assertMoneroEnabled(): void {
    if (!this.chains.includes("monero")) throwMoneroDisabled();
  }

  private async snapshots(password?: string) {
    await ensureStorageUnlocked(this.storage, password);
    return loadWalletSnapshots({
      storage: this.storage,
      memory: this.memory,
    });
  }

  private checksAddresses(): boolean {
    return this.duplicatePolicy !== "none";
  }

  private checksMnemonicIdentity(): boolean {
    return this.duplicatePolicy === "strict";
  }

  /** chainId:normalizedAddress → owner (for sync addAccount checks). */
  private readonly addressOwners = new Map<string, WalletDuplicate>();
  private addressIndexReady = false;

  private addressKey(chainId: GrayChainId, address: string): string {
    const norm = normalizeAddress({ chainId, address });
    return `${chainId}:${(norm ?? address).trim().toLowerCase()}`;
  }

  private async ensureAddressIndex(password?: string): Promise<void> {
    if (!this.checksAddresses() || this.addressIndexReady) return;
    this.addressOwners.clear();
    const snaps = await this.snapshots(password);
    for (const s of snaps) this.indexSnapshot(s);
    this.addressIndexReady = true;
  }

  private indexSnapshot(snapshot: GrayWalletSnapshot): void {
    if (!this.checksAddresses()) return;
    for (const row of snapshot.chains) {
      this.addressOwners.set(this.addressKey(row.chainId, row.address), {
        id: snapshot.id,
        label: snapshot.label,
        kind: snapshot.kind,
        chains: [row.chainId],
      });
    }
  }

  private unindexWallet(walletId: string): void {
    for (const [key, owner] of this.addressOwners) {
      if (owner.id === walletId) this.addressOwners.delete(key);
    }
  }

  /** Sync — used by addAccount. Index must already be warm. */
  private assertAddressFree(
    walletId: string,
    address: string,
    chainIds: readonly GrayChainId[],
  ): void {
    if (!this.checksAddresses()) return;
    for (const chainId of chainIds) {
      const hit = this.addressOwners.get(this.addressKey(chainId, address));
      if (hit && hit.id !== walletId) throwDuplicate("Address", hit);
    }
  }

  private async assertSnapshotAddressesFree(
    candidate: GrayWalletSnapshot,
    password?: string,
  ): Promise<void> {
    if (!this.checksAddresses()) return;
    await this.ensureAddressIndex(password);
    const snaps = await this.snapshots(password);
    const hit = findSnapshotAddressConflicts(snaps, candidate);
    if (hit) throwDuplicate("Address", hit);
  }

  private attachWalletGuards(wallet: Wallet): void {
    wallet._setCustomEvmChainResolver((chainId) =>
      this.chainsManager.isCustom(chainId) && this.chainsManager.isEnabled(chainId)
        ? this.chainsManager.getEvmChainId(chainId)
        : undefined,
    );
    if (!this.checksAddresses()) {
      wallet._setAddressConflictGuard(null);
      return;
    }
    wallet._setAddressConflictGuard((rows) => {
      for (const row of rows) {
        this.assertAddressFree(wallet.id, row.address, [row.chainId]);
      }
      for (const row of rows) {
        this.addressOwners.set(this.addressKey(row.chainId, row.address), {
          id: wallet.id,
          label: wallet.label,
          kind: wallet.kind,
          chains: [row.chainId],
        });
      }
    });
  }

  /** After import: if address conflicts, remove persisted wallet and throw. */
  private async commitWalletOrRollback(
    wallet: Wallet,
    password?: string,
  ): Promise<Wallet> {
    try {
      await this.assertSnapshotAddressesFree(wallet.toSnapshot(), password);
    } catch (err) {
      this.memory.delete(wallet.id);
      if (this.storage) {
        await this.storage.deleteWallet(wallet.id).catch(() => undefined);
      }
      throw err;
    }
    this.attachWalletGuards(wallet);
    this.memory.set(wallet.id, wallet);
    this.unindexWallet(wallet.id);
    this.indexSnapshot(wallet.toSnapshot());
    return wallet;
  }

  /**
   * Find wallets that already hold this seed phrase.
   * Returns `[]` if none. Exact match (normalized whitespace/case).
   */
  async findMnemonic(
    mnemonic: string,
    options?: { password?: string },
  ): Promise<WalletDuplicate[]> {
    const snaps = await this.snapshots(options?.password);
    return findMnemonicsInSnapshots(snaps, mnemonic);
  }

  /**
   * Find wallets that already hold an address derived from this private key.
   * Returns `[]` if none.
   * `family` / `chainId` optional — omit to scan all families on this client.
   */
  async findPrivateKey(
    privateKey: string,
    options?: {
      family?: ChainFamily;
      chainId?: GrayChainId;
      password?: string;
    },
  ): Promise<WalletDuplicate[]> {
    const snaps = await this.snapshots(options?.password);
    return findPrivateKeysInSnapshots(
      snaps,
      privateKey,
      options?.family,
      options?.chainId,
      this.chains,
    );
  }

  /**
   * Search stored receive addresses (prefix match for UI search).
   * `findAddress("0xsd", { password: pin })` → every address starting with `0xsd`.
   * Returns `[]` if none. `family` / `chainId` optional.
   */
  async findAddress(
    query: string,
    options?: {
      family?: ChainFamily;
      chainId?: GrayChainId;
      password?: string;
      /** @default "prefix" — use `"exact"` for full-address equality */
      mode?: "exact" | "prefix";
    },
  ): Promise<AddressMatch[]> {
    const snaps = await this.snapshots(options?.password);
    const chains =
      options?.family !== undefined
        ? targetChainsForImport(
            options.family,
            options.chainId,
            this.chains,
          )
        : options?.chainId
          ? [options.chainId]
          : [...this.chains];
    return searchAddressesInSnapshots(snaps, query, {
      chains,
      mode: options?.mode ?? "prefix",
    });
  }

  async create(options: CreateWalletOptions = {}): Promise<Wallet> {
    await ensureStorageUnlocked(this.storage, options.password);
    await this.ensureAddressIndex(options.password);
    const wallet = await Wallet.create(options, this.storage, this.chains);
    this.attachWalletGuards(wallet);
    this.memory.set(wallet.id, wallet);
    this.indexSnapshot(wallet.toSnapshot());
    return wallet;
  }

  async importMnemonic(options: ImportMnemonicOptions): Promise<Wallet> {
    await ensureStorageUnlocked(this.storage, options.password);
    await this.ensureAddressIndex(options.password);
    if (this.checksMnemonicIdentity()) {
      const hit = findMnemonicInSnapshots(
        await loadWalletSnapshots({
          storage: this.storage,
          memory: this.memory,
        }),
        options.mnemonic,
      );
      if (hit) throwDuplicate("Mnemonic", hit);
    }
    const wallet = await Wallet.importMnemonic(
      options,
      this.storage,
      this.chains,
    );
    return this.commitWalletOrRollback(wallet, options.password);
  }

  async importPrivateKey(options: ImportPrivateKeyOptions): Promise<Wallet> {
    if (options.family === "monero" || options.chainId === "monero") {
      this.assertMoneroEnabled();
    }
    await ensureStorageUnlocked(this.storage, options.password);
    await this.ensureAddressIndex(options.password);
    if (this.checksAddresses()) {
      const hit = findPrivateKeyInSnapshots(
        await loadWalletSnapshots({
          storage: this.storage,
          memory: this.memory,
        }),
        options.privateKey,
        options.family,
        options.chainId,
        this.chains,
      );
      if (hit) throwDuplicate("Private key", hit);
    }
    const wallet = await Wallet.importPrivateKey(
      options,
      this.storage,
      this.chains,
    );
    return this.commitWalletOrRollback(wallet, options.password);
  }

  async watch(options: WatchWalletOptions): Promise<Wallet> {
    if (options.family === "monero" || options.chainId === "monero") {
      this.assertMoneroEnabled();
      throw new GrayError({
        code: "unsupported_capability",
        message:
          "Monero watch-only is not supported — address alone cannot read balance (needs view-key sync). Use wallets.create / importMnemonic, then account.monero.sync().",
      });
    }
    await ensureStorageUnlocked(this.storage, options.password);
    await this.ensureAddressIndex(options.password);
    const target = targetChainsForImport(
      options.family,
      options.chainId,
      this.chains,
    );
    if (this.checksAddresses()) {
      const hit = findAddressInSnapshots(
        await loadWalletSnapshots({
          storage: this.storage,
          memory: this.memory,
        }),
        options.address,
        target,
      );
      if (hit) throwDuplicate("Address", hit);
    }
    const wallet = await Wallet.watch(options, this.storage, this.chains);
    return this.commitWalletOrRollback(wallet, options.password);
  }

  /** Ethereum JSON keystore V3 → EVM wallet (all EVM chains). */
  async importEvmKeystore(options: ImportEvmKeystoreOptions): Promise<Wallet> {
    const storagePassword = options.storagePassword ?? options.password;
    await ensureStorageUnlocked(this.storage, storagePassword);
    await this.ensureAddressIndex(storagePassword);
    // Decrypt first so we can check the PK before persisting
    const { Wallet: EthersWallet } = await import("ethers");
    const json =
      typeof options.json === "string"
        ? options.json
        : JSON.stringify(options.json);
    const eth = await EthersWallet.fromEncryptedJson(json, options.password);
    if (this.checksAddresses()) {
      const hit = findPrivateKeyInSnapshots(
        await loadWalletSnapshots({
          storage: this.storage,
          memory: this.memory,
        }),
        eth.privateKey,
        "evm",
        undefined,
        this.chains,
      );
      if (hit) throwDuplicate("Private key", hit);
    }
    const wallet = await Wallet.importPrivateKey(
      {
        privateKey: eth.privateKey,
        family: "evm",
        ...(options.label ? { label: options.label } : {}),
        ...(options.id ? { id: options.id } : {}),
      },
      this.storage,
      this.chains,
    );
    return this.commitWalletOrRollback(wallet, storagePassword);
  }

  /** List wallet metas (storage if set, else this session). */
  async list(): Promise<GrayWalletMeta[]> {
    if (this.storage) {
      return this.storage.listWallets();
    }
    return [...this.memory.values()].map((w) => {
      if (w.kind === "native_monero") {
        const mw = w as MoneroWallet;
        return {
          id: mw.id,
          label: mw.label,
          kind: mw.kind,
          ...(mw.monero.seedType ? { seedType: mw.monero.seedType } : {}),
        };
      }
      const hd = w as Wallet;
      return {
        id: hd.id,
        label: hd.label,
        kind: hd.kind,
        ...(Object.keys(hd.paths).length ? { paths: hd.paths } : {}),
      };
    });
  }

  /**
   * Open wallet by id (from memory or storage).
   * Encrypted storage: pass `password` (same PIN as keystore create).
   * BIP-39 → {@link Wallet}; native Monero → {@link MoneroWallet}.
   */
  async open(
    id: string,
    options?: { password?: string },
  ): Promise<OpenedWallet> {
    await ensureStorageUnlocked(this.storage, options?.password);
    await this.ensureAddressIndex(options?.password);
    let cached = this.memory.get(id);
    if (cached?.isLocked) {
      this.memory.delete(id);
      cached = undefined;
    }
    if (cached) {
      if (cached.kind === "native_monero") this.assertMoneroEnabled();
      if (cached.kind !== "native_monero") {
        this.attachWalletGuards(cached as Wallet);
      }
      return cached;
    }

    if (!this.storage) {
      throw new GrayError({
        code: "not_found",
        message: `Wallet not found: ${id}`,
      });
    }
    await ensureStorageUnlocked(this.storage, options?.password);
    const snapshot = await this.storage.getWallet(id);
    if (!snapshot) {
      throw new GrayError({
        code: "not_found",
        message: `Wallet not found: ${id}`,
      });
    }
    if (snapshot.kind === "native_monero") {
      this.assertMoneroEnabled();
      const wallet = await MoneroWallet.fromSnapshot(snapshot, this.storage);
      this.memory.set(wallet.id, wallet);
      this.indexSnapshot(wallet.toSnapshot());
      return wallet;
    }
    const wallet = Wallet.fromSnapshot(snapshot, this.storage);
    this.attachWalletGuards(wallet);
    this.memory.set(wallet.id, wallet);
    this.indexSnapshot(wallet.toSnapshot());
    return wallet;
  }

  /**
   * Wipe key material of every opened wallet from memory and lock the
   * storage session. Re-open wallets with {@link open} (password required for
   * encrypted keystores).
   */
  async lock(): Promise<void> {
    const opened = [...this.memory.values()];
    this.memory.clear();
    for (const wallet of opened) {
      await wallet.lock();
    }
    this.storage?.lock?.();
  }

  async remove(
    id: string,
    options?: { password?: string },
  ): Promise<void> {
    this.memory.delete(id);
    this.unindexWallet(id);
    if (this.storage) {
      await ensureStorageUnlocked(this.storage, options?.password);
      await this.storage.deleteWallet(id);
    }
  }

  /**
   * Wipe every wallet in memory + storage.
   * Encrypted keystore: same PIN as create. No storage / encryption:false: no PIN.
   */
  async reset(options?: { password?: string }): Promise<void> {
    this.memory.clear();
    this.addressOwners.clear();
    this.addressIndexReady = false;
    if (!this.storage) return;

    if (typeof this.storage.reset === "function") {
      await this.storage.reset(
        options?.password !== undefined
          ? { password: options.password }
          : undefined,
      );
      return;
    }

    await ensureStorageUnlocked(this.storage, options?.password);
    const list = await this.storage.listWallets();
    for (const w of list) {
      await this.storage.deleteWallet(w.id);
    }
  }
}

/**
 * Gray client entry — optional storage, chain allowlist, wallets API.
 *
 * @example
 * ```js
 * const keystore = await GrayKeystore.create({
 *   sqlite: { path: "./gray-wallets.db" },
 *   password: pin,
 * });
 * const client = await GrayClient.create({
 *   storage: keystore,
 *   // omit chains → all Gray chains; set to lock support:
 *   // chains: ["ethereum", "base", "solana"],
 *   // register custom chains:
 *   // customChains: [{ id: "my-chain", ... }],
 * });
 * const wallet = await client.wallets.create({ label: "Main", password: pin });
 * ```
 */
export class GrayClient {
  readonly wallets: Wallets;
  readonly storage: GrayStorage | null;
  /**
   * Chains manager — Gray catalog + custom chains.
   *
   * - `chains.ids` — effective allowlist (Gray + custom enabled)
   * - `chains.list()` — all chains (catalog + custom)
   * - `chains.addCustom(def)` — register a custom chain
   * - `chains.removeCustom(id)` — remove a custom chain
   * - `chains.get(id)` — get chain info
   */
  readonly chains: ChainsManager;

  private constructor(
    storage: GrayStorage | null,
    chainsManager: ChainsManager,
    duplicatePolicy: DuplicatePolicy,
  ) {
    this.storage = storage;
    this.chains = chainsManager;
    this.wallets = new Wallets(storage, chainsManager, duplicatePolicy);
  }

  static async create(options: GrayCreateOptions = {}): Promise<GrayClient> {
    assertRuntimeGlobals();
    const chainsManager = new ChainsManager({
      ...(options.chains ? { chains: options.chains } : {}),
      ...(options.customChains ? { customChains: options.customChains } : {}),
    });
    // Substrate derivation is synchronous and needs sr25519 ready. Chains
    // enabled later via `chains.add` need `await ensurePolkadotCrypto()` first.
    const needsSubstrate = chainsManager.ids.some((id) => {
      const family = chainsManager.get(id)?.family;
      return family === "polkadot" || family === "bittensor";
    });
    if (needsSubstrate) await ensurePolkadotCrypto();
    return new GrayClient(
      options.storage ?? null,
      chainsManager,
      options.duplicates ?? "strict",
    );
  }

  /** Address detection scoped to this client's Gray chains. */
  detectAddress(address: string): DetectAddressResult {
    return detectAddressFn(address, { chains: this.chains.grayIds });
  }

  /** Private-key detection scoped to this client's Gray chains. */
  detectPrivateKey(privateKey: string): DetectPrivateKeyResult {
    return detectPrivateKeyFn(privateKey, { chains: this.chains.grayIds });
  }

  /**
   * Zeroize key material of all opened wallets and lock the storage session.
   * Same as `client.wallets.lock()`.
   */
  async lock(): Promise<void> {
    await this.wallets.lock();
  }
}
