import {
  GrayError,
  requireChain,
  type ChainFamily,
  type GrayChainId,
} from "@gray3/core";
import {
  Account,
  chainsForFamilyImport,
  deriveChainIdForFamily,
} from "./account.js";
import {
  generateMnemonic,
  mnemonicToSeed,
  strengthFromWordCount,
  validateMnemonic,
} from "./mnemonic.js";
import { KeyVault, phraseArgs } from "./vault.js";
import {
  deriveFromPrivateKey,
  deriveFromSeed,
  resolveHdPlacement,
} from "./derive/derive.js";
import { gramWalletAddresses } from "./derive/gram-wallet.js";
import { resolveAllAddresses } from "./derive/all-addresses.js";
import { validateAddress } from "./address.js";
import {
  assertValidFamilyPaths,
  bitcoinTypePaths,
  chainHasCustomPath,
  customPathForChain,
} from "./paths.js";
import { resolveWalletChains } from "./wallet-chains.js";
import { newId } from "./id.js";
import { runInBackground } from "./background.js";
import type {
  AddAccountOptions,
  CreateWalletOptions,
  FamilyPaths,
  ImportMnemonicOptions,
  ImportPrivateKeyOptions,
} from "./types.js";
import type {
  AddressTypeEntry,
  GrayStorage,
  GrayStoredAccount,
  GrayStoredChain,
  GrayWalletKind,
  GrayWalletSecret,
  GrayWalletSnapshot,
} from "./storage.js";

export type WatchWalletOptions = {
  address: string;
  /**
   * Family to watch — `"evm"` covers all EVM networks with the same address.
   * When not `"evm"`, pass `chainId` (solana, tron, litecoin, …).
   * **Monero is not supported** (needs view-key sync).
   */
  family: ChainFamily;
  /** Required when `family !== "evm"`. Ignored for `"evm"`. */
  chainId?: GrayChainId;
  label?: string;
  id?: string;
  /** Keystore PIN when storage is encrypted. Ignored without storage. */
  password?: string;
};

/** Ethereum JSON keystore V3 → EVM private-key wallet (all EVM chains). */
export type ImportEvmKeystoreOptions = {
  /** Ethereum JSON keystore (V3) string or object. */
  json: string | object;
  /** Decrypts the Ethereum JSON keystore file. */
  password: string;
  label?: string;
  id?: string;
  /**
   * Gray keystore PIN (storage) — same as `GrayKeystore.create({ password })`.
   * Defaults to `password` when omitted.
   */
  storagePassword?: string;
};

export type AccountSummary = {
  id: string;
  index: number;
  label?: string;
};

/**
 * Wallet-level Monero meta on BIP-39 HD — same `.monero` name as native
 * {@link MoneroWallet.monero} so `client.wallets.open()` IntelliSense always lists it.
 * Sync / send / subaddresses stay on `account(i).monero`.
 */
export class WalletMoneroMeta {
  /** @internal */
  constructor(private readonly owner: Wallet) {}

  /** Always `null` on BIP-39 — native Polyseed/Legacy only. */
  get seedType(): null {
    return null;
  }

  /** Always `null` on BIP-39 — native Polyseed only. */
  get birthdayUnix(): null {
    return null;
  }

  /** BIP-39 mnemonic when `kind === "mnemonic"`; otherwise `null`. */
  exportMnemonic(): string | null {
    if (this.owner.kind !== "mnemonic") return null;
    return this.owner.exportMnemonic();
  }
}

/**
 * Self-custody wallet — HD, private-key, or watch-only.
 */
export class Wallet {
  readonly id: string;
  label: string;
  readonly kind: GrayWalletKind;
  /**
   * Monero meta — same property as native wallets for `open()` IntelliSense.
   * BIP-39: `seedType` / `birthdayUnix` are null; use `account(i).monero` for sync/send.
   */
  readonly monero: WalletMoneroMeta;
  /** @internal */
  readonly vault = new KeyVault();

  private enabled: GrayChainId[] = [];
  private familyPaths: FamilyPaths = {};
  private slots: Account[] = [];
  private bip39Passphrase = "";
  private storage: GrayStorage | null = null;
  private createdAt: string;
  private updatedAt: string;
  private persistQueued = false;
  private hydrating = false;
  /**
   * Optional cross-wallet address collision check (set by {@link Wallets}).
   * Used when `duplicates` is `"strict"` or `"address"`.
   */
  private assertAddressesFree:
    | ((rows: Array<{ chainId: GrayChainId; address: string }>) => void)
    | null = null;

  private constructor(opts: {
    id: string;
    label: string;
    kind: GrayWalletKind;
    storage?: GrayStorage | null;
    createdAt?: string;
    updatedAt?: string;
  }) {
    this.id = opts.id;
    this.label = opts.label;
    this.kind = opts.kind;
    this.storage = opts.storage ?? null;
    const now = new Date().toISOString();
    this.createdAt = opts.createdAt ?? now;
    this.updatedAt = opts.updatedAt ?? now;
    this.monero = new WalletMoneroMeta(this);
    // Set by create / import / fromSnapshot — not defaulted here.
  }

  /** @internal */
  _setStorage(storage: GrayStorage | null): void {
    this.storage = storage;
  }

  /** @internal Attached by Wallets for duplicate address policy. */
  _setAddressConflictGuard(
    assertAddressesFree:
      | ((rows: Array<{ chainId: GrayChainId; address: string }>) => void)
      | null,
  ): void {
    this.assertAddressesFree = assertAddressesFree;
  }

  get paths(): FamilyPaths {
    return { ...this.familyPaths };
  }

  get enabledChains(): GrayChainId[] {
    return [...this.enabled];
  }

  /** Rename this wallet (persists when storage is set). */
  renameLabel(label: string): this {
    const next = label.trim();
    if (!next) {
      throw new GrayError({
        code: "invalid_argument",
        message: "label must be non-empty",
      });
    }
    this.label = next;
    runInBackground(this.persist(), (err) => {
      this.lastPersistError = err;
    });
    return this;
  }

  /**
   * Last error from a background persist (`renameLabel`, `addAccount`), or `null`.
   * Call {@link persist} to retry.
   */
  lastPersistError: unknown = null;

  /** True after {@link lock} — key material has been wiped from memory. */
  get isLocked(): boolean {
    return this.vault.isCleared;
  }

  /**
   * Wipe this wallet's key material from memory (seed / private-key buffers are
   * zeroized; the mnemonic string reference is dropped). Signing / export throw
   * afterwards; re-open via `client.wallets.open(id, { password })`.
   */
  lock(): void {
    this.vault.clear();
  }

  /** Summaries for UI list. */
  accounts(): AccountSummary[] {
    return this.slots.map((a) => ({
      id: a.id,
      index: a.index,
      ...(a.label ? { label: a.label } : {}),
    }));
  }

  /** Get account by HD index or by id string. */
  account(indexOrId: number | string | { index?: number; id?: string }): Account {
    if (typeof indexOrId === "number") {
      const a = this.slots.find((s) => s.index === indexOrId);
      if (!a) {
        throw new GrayError({
          code: "not_found",
          message: `Account index ${indexOrId} not found`,
        });
      }
      return a;
    }
    if (typeof indexOrId === "string") {
      const a = this.slots.find((s) => s.id === indexOrId);
      if (!a) {
        throw new GrayError({
          code: "not_found",
          message: `Account not found: ${indexOrId}`,
        });
      }
      return a;
    }
    if (indexOrId.id) return this.account(indexOrId.id);
    if (indexOrId.index !== undefined) return this.account(indexOrId.index);
    throw new GrayError({
      code: "invalid_argument",
      message: "account() requires index or id",
    });
  }

  async persist(): Promise<void> {
    if (!this.storage) return;
    this.updatedAt = new Date().toISOString();
    await this.storage.putWallet(this.toSnapshot());
    this.lastPersistError = null;
  }

  /** Debounced persist for mutations. */
  private schedulePersist(): void {
    if (!this.storage || this.hydrating || this.persistQueued) return;
    this.persistQueued = true;
    setTimeout(() => {
      this.persistQueued = false;
      runInBackground(this.persist(), (err) => {
        this.lastPersistError = err;
      });
    }, 0);
  }

  private host() {
    return {
      kind: this.kind,
      vault: this.vault,
      persist: () => this.persist(),
      paths: () => this.paths,
      customEvmChainId: (chainId: string) => this.customEvmChainResolver?.(chainId),
    };
  }

  private customEvmChainResolver: ((chainId: string) => number | undefined) | null =
    null;

  /** @internal Client custom-chain registry lookup (set by `client.wallets`). */
  _setCustomEvmChainResolver(
    resolver: ((chainId: string) => number | undefined) | null,
  ): void {
    this.customEvmChainResolver = resolver;
  }

  /**
   * Add next HD account.
   * Chains with a wallet-level custom path (`paths.evm`, `paths.bitcoin`, …)
   * are derived on Account 0 only and skipped afterward.
   * Bitcoin type slots (`bitcoin_nested`, …) do not skip the chain — only
   * `bitcoin` / `bitcoin_native` count as a primary custom path.
   */
  addAccount(options: AddAccountOptions = {}): Account {
    if (this.kind !== "mnemonic") {
      throw new GrayError({
        code: "invalid_argument",
        message: "addAccount is only for mnemonic wallets",
      });
    }
    if (!this.vault.hasSeed()) {
      throw new GrayError({
        code: "invalid_argument",
        message: "No HD seed",
      });
    }

    const allChains = this.enabled;
    for (const c of allChains) requireChain(c);

    const index =
      options.index !== undefined ? options.index : this.nextIndex();
    if (this.slots.some((s) => s.index === index)) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Account index ${index} already exists`,
      });
    }

    const isFirstAccount = this.slots.length === 0;
    const chains = allChains.filter((chainId) => {
      if (!chainHasCustomPath(this.familyPaths, chainId)) return true;
      return isFirstAccount;
    });

    if (!chains.length) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "No chains left to derive — all enabled chains use wallet-level custom paths (only on Account 1)",
      });
    }

    const slotId = options.id?.trim() || newId("acc");
    const rows = chains.map((chainId) => {
      const customPath = customPathForChain(this.familyPaths, chainId);
      const placement = resolveHdPlacement({
        chainId,
        index,
        ...(customPath ? { path: customPath } : {}),
      });
      return this.deriveRow({
        chainId,
        index: placement.index,
        path: placement.path,
        accountId: slotId,
        /** Wallet account index — BIP defaults for unset bitcoin_* types. */
        addressIndex: index,
      });
    });

    this.assertAddressesFree?.(
      rows.map((r) => ({ chainId: r.chainId, address: r.address })),
    );

    const label = options.label?.trim() || `Account ${index + 1}`;
    const account = new Account({
      id: slotId,
      index,
      label,
      chains: rows,
      host: this.host(),
    });
    this.slots.push(account);
    this.slots.sort((a, b) => a.index - b.index);
    this.schedulePersist();
    return account;
  }

  addAccounts(count: number, options: Omit<AddAccountOptions, "index" | "id"> = {}): Account[] {
    if (!Number.isInteger(count) || count < 1) {
      throw new GrayError({
        code: "invalid_argument",
        message: "count must be a positive integer",
      });
    }
    const start = this.nextIndex();
    const out: Account[] = [];
    for (let i = 0; i < count; i++) {
      const index = start + i;
      out.push(
        this.addAccount({
          index,
          label: options.label?.trim()
            ? `${options.label.trim()} ${i + 1}`
            : `Account ${index + 1}`,
        }),
      );
    }
    return out;
  }

  exportMnemonic(): string {
    if (this.kind !== "mnemonic") {
      throw new GrayError({
        code: "unsupported_capability",
        message: "Wallet has no mnemonic",
      });
    }
    return this.vault.getMnemonic();
  }

  /** @internal */
  toSnapshot(): GrayWalletSnapshot {
    const accounts: GrayStoredAccount[] = this.slots.map((a) => {
      const monero = a._getMoneroCache();
      const subaddresses = a.monero._storedSubaddresses();
      return {
        id: a.id,
        index: a.index,
        ...(a.label ? { label: a.label } : {}),
        ...(monero ? { monero } : {}),
        ...(subaddresses.length ? { subaddresses } : {}),
      };
    });
    const chains: GrayStoredChain[] = [];
    for (const a of this.slots) {
      for (const c of a._chainRows()) {
        chains.push({
          id: c.id,
          accountId: a.id,
          chainId: c.chainId,
          address: c.address,
          index: c.index,
          path: c.path,
          family: c.family,
          ...(c.gram ? { gram: { w5: c.gram.w5, v4r2: c.gram.v4r2 } } : {}),
          ...(c.allAddresses?.length
            ? { allAddresses: c.allAddresses.map((e) => ({ ...e })) }
            : {}),
          ...(a.label ? { label: a.label } : {}),
        });
      }
    }
    return {
      id: this.id,
      label: this.label,
      kind: this.kind,
      ...(Object.keys(this.familyPaths).length
        ? { paths: { ...this.familyPaths } }
        : {}),
      enabledChains: [...this.enabled],
      accounts,
      chains,
      secret: this.exportSecret(),
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    };
  }

  private exportSecret(): GrayWalletSecret {
    if (this.kind === "watch") return { kind: "watch" };
    if (this.kind === "mnemonic") {
      return {
        kind: "mnemonic",
        mnemonic: this.vault.getMnemonic(),
        ...(this.bip39Passphrase
          ? { bip39Passphrase: this.bip39Passphrase }
          : {}),
      };
    }
    const row = this.slots[0]?._chainRows()[0];
    if (!row || !this.vault.hasImportedKey(row.id)) {
      throw new GrayError({
        code: "invalid_argument",
        message: "Private-key wallet has no key to save",
      });
    }
    return {
      kind: "private_key",
      privateKey: "0x" + bytesToHexSafe(this.vault.getImportedKey(row.id)),
      chainId: row.chainId,
    };
  }

  private deriveRow(input: {
    chainId: GrayChainId;
    index: number;
    path: string;
    accountId: string;
    /** Wallet account index for multi-format BIP defaults (bitcoin_*). */
    addressIndex?: number;
  }) {
    const chain = requireChain(input.chainId);
    const derived = deriveFromSeed({
      seed: this.vault.getSeed(),
      chainId: input.chainId,
      path: input.path,
      ...phraseArgs(this.vault, input.chainId),
    });
    const check = validateAddress({
      chainId: input.chainId,
      address: derived.address,
    });
    if (!check.valid) {
      throw new GrayError({
        code: "internal",
        message: `Derived address failed validation on ${input.chainId}: ${check.message}`,
        httpStatus: 500,
      });
    }
    const multiIndex = input.addressIndex ?? input.index;
    return {
      id: newId("chn"),
      chainId: input.chainId,
      address: derived.address,
      index: input.index,
      path: input.path,
      family: chain.family,
      ...(input.chainId === "gram"
        ? gramPersistFields(derived.publicKey)
        : {}),
      allAddresses: resolveAllAddresses({
        chainId: input.chainId,
        index: multiIndex,
        primaryAddress: derived.address,
        seed: this.vault.getSeed(),
        ...(input.chainId === "gram"
          ? { publicKey: derived.publicKey }
          : {}),
        ...(input.chainId === "bitcoin"
          ? { bitcoinPaths: bitcoinTypePaths(this.familyPaths) }
          : {}),
      }),
    };
  }

  private nextIndex(): number {
    if (!this.slots.length) return 0;
    return Math.max(...this.slots.map((s) => s.index)) + 1;
  }

  private bootstrapHd(
    options: CreateWalletOptions | ImportMnemonicOptions,
  ): void {
    this.hydrating = true;
    try {
      // this.enabled already set from client init chains (frozen into snapshot)
      const paths = { ...(options.paths ?? {}) };
      assertValidFamilyPaths(paths);
      this.familyPaths = paths;
      const n = options.accounts ?? 1;
      for (let i = 0; i < n; i++) {
        this.addAccount({
          index: i,
          label: i === 0 ? "Account 1" : `Account ${i + 1}`,
        });
      }
    } finally {
      this.hydrating = false;
    }
  }

  static async create(
    options: CreateWalletOptions = {},
    storage?: GrayStorage | null,
    enabledChains?: readonly GrayChainId[],
  ): Promise<Wallet> {
    const strength =
      options.strength ?? strengthFromWordCount(options.wordCount ?? 12);
    const mnemonic = generateMnemonic(strength);
    const wallet = new Wallet({
      id: newId("wal"),
      label: options.label?.trim() || "Gray Wallet",
      kind: "mnemonic",
      storage: storage ?? null,
    });
    wallet.enabled = resolveWalletChains(enabledChains);
    wallet.bip39Passphrase = options.bip39Passphrase ?? "";
    const seed = mnemonicToSeed(mnemonic, wallet.bip39Passphrase);
    wallet.vault.setMnemonic(mnemonic, seed, wallet.bip39Passphrase);
    wallet.bootstrapHd(options);
    await wallet.persist();
    return wallet;
  }

  static async importMnemonic(
    options: ImportMnemonicOptions,
    storage?: GrayStorage | null,
    enabledChains?: readonly GrayChainId[],
  ): Promise<Wallet> {
    if (!validateMnemonic(options.mnemonic)) {
      throw new GrayError({
        code: "invalid_argument",
        message: "Invalid BIP-39 mnemonic",
      });
    }
    const wallet = new Wallet({
      id: options.id?.trim() || newId("wal"),
      label: options.label?.trim() || "Imported Wallet",
      kind: "mnemonic",
      storage: storage ?? null,
    });
    wallet.enabled = resolveWalletChains(enabledChains);
    wallet.bip39Passphrase = options.bip39Passphrase ?? "";
    const normalized = options.mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
    const seed = mnemonicToSeed(normalized, wallet.bip39Passphrase);
    wallet.vault.setMnemonic(normalized, seed, wallet.bip39Passphrase);
    wallet.bootstrapHd(options);
    await wallet.persist();
    return wallet;
  }

  static async importPrivateKey(
    options: ImportPrivateKeyOptions,
    storage?: GrayStorage | null,
    enabledChains?: readonly GrayChainId[],
  ): Promise<Wallet> {
    const allow = enabledChains?.length
      ? resolveWalletChains(enabledChains)
      : undefined;
    const deriveId = deriveChainIdForFamily(
      options.family,
      options.chainId,
      allow,
    );
    const chainIds = chainsForFamilyImport(
      options.family,
      options.chainId,
      allow,
    );
    const derived = deriveFromPrivateKey({
      privateKey: options.privateKey,
      chainId: deriveId,
    });
    const check = validateAddress({
      chainId: deriveId,
      address: derived.address,
    });
    if (!check.valid) {
      throw new GrayError({
        code: "invalid_argument",
        message: check.message ?? "Derived address invalid",
      });
    }

    const wallet = new Wallet({
      id: options.id?.trim() || newId("wal"),
      label: options.label?.trim() || "Imported Key",
      kind: "private_key",
      storage: storage ?? null,
    });
    wallet.enabled = chainIds;
    const accountId = newId("acc");
    const keyId = newId("chn");

    const chains = chainIds.map((cid) => {
      const entry = requireChain(cid);
      let address = derived.address;
      let path = derived.path;
      let publicKey = derived.publicKey;
      let privateKey = derived.privateKey;
      if (entry.family !== derived.family) {
        const d = deriveFromPrivateKey({
          privateKey: options.privateKey,
          chainId: cid,
        });
        address = d.address;
        path = d.path;
        publicKey = d.publicKey;
        privateKey = d.privateKey;
      }
      // Row ids are storage primary keys — one per (key, chain).
      const rowId = chainIds.length > 1 ? `${keyId}:${cid}` : keyId;
      wallet.vault.setImportedKey(rowId, privateKey);
      return {
        id: rowId,
        chainId: cid,
        address,
        index: 0,
        path,
        family: entry.family,
        ...(cid === "gram" ? gramPersistFields(publicKey) : {}),
        allAddresses: resolveAllAddresses({
          chainId: cid,
          index: 0,
          primaryAddress: address,
          privateKey,
          ...(cid === "gram" ? { publicKey } : {}),
        }),
      };
    });

    const account = new Account({
      id: accountId,
      index: 0,
      label: options.label?.trim() || "Account 1",
      host: wallet.host(),
      chains,
    });
    wallet.slots.push(account);
    await wallet.persist();
    return wallet;
  }

  static async watch(
    options: WatchWalletOptions,
    storage?: GrayStorage | null,
    enabledChains?: readonly GrayChainId[],
  ): Promise<Wallet> {
    if (
      options.family === "monero" ||
      options.chainId === "monero"
    ) {
      throw new GrayError({
        code: "unsupported_capability",
        message:
          "Monero watch-only is not supported — address alone cannot read balance (needs view-key sync). Use wallets.create / importMnemonic, then account.monero.sync().",
      });
    }
    const allow = enabledChains?.length
      ? resolveWalletChains(enabledChains)
      : undefined;
    const chainIds = chainsForFamilyImport(
      options.family,
      options.chainId,
      allow,
    );
    const validateId = chainIds[0]!;
    const check = validateAddress({
      chainId: validateId,
      address: options.address,
    });
    if (!check.valid) {
      throw new GrayError({
        code: "invalid_argument",
        message: check.message ?? "Invalid address",
      });
    }
    const address = check.normalized ?? options.address.trim();
    const wallet = new Wallet({
      id: options.id?.trim() || newId("wal"),
      label: options.label?.trim() || "Watch Wallet",
      kind: "watch",
      storage: storage ?? null,
    });
    wallet.enabled = chainIds;
    const accountId = newId("acc");
    const account = new Account({
      id: accountId,
      index: 0,
      label: "Account 1",
      host: wallet.host(),
      chains: chainIds.map((cid) => {
        const entry = requireChain(cid);
        return {
          id: newId("chn"),
          chainId: cid,
          address,
          index: 0,
          path: "",
          family: entry.family,
          allAddresses: [{ address, type: "default" }],
        };
      }),
    });
    wallet.slots.push(account);
    await wallet.persist();
    return wallet;
  }

  /** Decrypt Ethereum JSON keystore V3 → EVM private-key wallet. */
  static async importEvmKeystore(
    options: ImportEvmKeystoreOptions,
    storage?: GrayStorage | null,
    enabledChains?: readonly GrayChainId[],
  ): Promise<Wallet> {
    const { Wallet: EthersWallet } = await import("ethers");
    const json =
      typeof options.json === "string"
        ? options.json
        : JSON.stringify(options.json);
    const eth = await EthersWallet.fromEncryptedJson(json, options.password);
    return Wallet.importPrivateKey(
      {
        privateKey: eth.privateKey,
        family: "evm",
        ...(options.label ? { label: options.label } : {}),
        ...(options.id ? { id: options.id } : {}),
      },
      storage,
      enabledChains,
    );
  }

  /** Restore from storage snapshot. */
  static fromSnapshot(
    snapshot: GrayWalletSnapshot,
    storage?: GrayStorage | null,
  ): Wallet {
    const wallet = new Wallet({
      id: snapshot.id,
      label: snapshot.label,
      kind: snapshot.kind,
      storage: storage ?? null,
      ...(snapshot.createdAt ? { createdAt: snapshot.createdAt } : {}),
      ...(snapshot.updatedAt ? { updatedAt: snapshot.updatedAt } : {}),
    });
    wallet.hydrating = true;
    try {
      // Frozen at create/import — catalog growth does not expand old wallets.
      wallet.enabled = snapshot.enabledChains?.length
        ? [...snapshot.enabledChains]
        : resolveWalletChains();
      if (snapshot.paths) {
        assertValidFamilyPaths(snapshot.paths);
        wallet.familyPaths = { ...snapshot.paths };
      }

      const secret = snapshot.secret;
      if (secret.kind === "mnemonic") {
        wallet.bip39Passphrase = secret.bip39Passphrase ?? "";
        const seed = mnemonicToSeed(secret.mnemonic, wallet.bip39Passphrase);
        wallet.vault.setMnemonic(secret.mnemonic, seed, wallet.bip39Passphrase);
      }

      const byAccount = new Map<string, typeof snapshot.chains>();
      for (const c of snapshot.chains) {
        const list = byAccount.get(c.accountId) ?? [];
        list.push(c);
        byAccount.set(c.accountId, list);
      }

      const accountMetas: GrayStoredAccount[] =
        snapshot.accounts.length > 0
          ? snapshot.accounts
          : [...byAccount.keys()].map((id, i) => ({
              id,
              index: byAccount.get(id)?.[0]?.index ?? i,
            }));

      for (const meta of accountMetas) {
        const chainMetas = byAccount.get(meta.id) ?? [];
        const rows = chainMetas.map((c) => {
          const allAddresses =
            c.allAddresses?.length
              ? c.allAddresses
              : c.gram?.w5 && c.gram?.v4r2
                ? [
                    { address: c.gram.w5, type: "w5" },
                    { address: c.gram.v4r2, type: "v4r2" },
                  ]
                : undefined;
          return {
            id: c.id,
            chainId: c.chainId,
            address: c.address,
            index: c.index,
            path: c.path,
            family: c.family,
            ...(c.gram?.w5 && c.gram?.v4r2
              ? { gram: { w5: c.gram.w5, v4r2: c.gram.v4r2 } }
              : {}),
            ...(allAddresses ? { allAddresses } : {}),
          };
        });

        if (secret.kind === "mnemonic" && rows.length) {
          for (const row of rows) {
            const derived = deriveFromSeed({
              seed: wallet.vault.getSeed(),
              chainId: row.chainId,
              index: row.index,
              ...(row.path ? { path: row.path } : {}),
              ...phraseArgs(wallet.vault, row.chainId),
            });
            if (derived.address !== row.address) {
              throw new GrayError({
                code: "internal",
                message: `Stored address mismatch on ${row.chainId}`,
                httpStatus: 500,
              });
            }
            // Rows without both Gram contract addresses get them from the key.
            if (row.chainId === "gram" && !row.gram) {
              Object.assign(row, gramPersistFields(derived.publicKey));
            }
            if (!row.allAddresses?.length) {
              row.allAddresses = resolveAllAddresses({
                chainId: row.chainId,
                index: row.index,
                primaryAddress: row.address,
                seed: wallet.vault.getSeed(),
                ...(row.chainId === "gram"
                  ? {
                      publicKey: derived.publicKey,
                      ...(row.gram ? { gram: row.gram } : {}),
                    }
                  : {}),
                ...(row.chainId === "bitcoin"
                  ? { bitcoinPaths: bitcoinTypePaths(wallet.familyPaths) }
                  : {}),
              });
            }
          }
        }

        if (secret.kind === "private_key") {
          const primary = deriveFromPrivateKey({
            privateKey: secret.privateKey,
            chainId: secret.chainId,
          });
          for (const row of rows) {
            const rowEntry = requireChain(row.chainId);
            const derived =
              row.chainId === secret.chainId ||
              rowEntry.family === primary.family
                ? primary
                : deriveFromPrivateKey({
                    privateKey: secret.privateKey,
                    chainId: row.chainId,
                  });
            if (derived.address !== row.address) {
              throw new GrayError({
                code: "internal",
                message: `Stored address mismatch on ${row.chainId}`,
                httpStatus: 500,
              });
            }
            wallet.vault.setImportedKey(row.id, derived.privateKey);
            if (row.chainId === "gram" && !row.gram) {
              Object.assign(row, gramPersistFields(derived.publicKey));
            }
            if (!row.allAddresses?.length) {
              row.allAddresses = resolveAllAddresses({
                chainId: row.chainId,
                index: row.index,
                primaryAddress: row.address,
                privateKey: derived.privateKey,
                ...(row.chainId === "gram"
                  ? { publicKey: derived.publicKey }
                  : {}),
                ...(row.chainId === "bitcoin"
                  ? { bitcoinPaths: bitcoinTypePaths(wallet.familyPaths) }
                  : {}),
              });
            }
          }
        }

        wallet.slots.push(
          new Account({
            id: meta.id,
            index: meta.index,
            ...(meta.label ? { label: meta.label } : {}),
            ...(meta.monero ? { monero: meta.monero } : {}),
            ...(meta.subaddresses?.length
              ? { subaddresses: meta.subaddresses }
              : {}),
            chains: rows,
            host: wallet.host(),
          }),
        );
      }
      wallet.slots.sort((a, b) => a.index - b.index);
    } finally {
      wallet.hydrating = false;
    }
    return wallet;
  }
}

function bytesToHexSafe(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Persist both Gram wallet contract addresses from one public key. */
function gramPersistFields(publicKey: Uint8Array): {
  gram: { w5: string; v4r2: string };
} {
  const both = gramWalletAddresses(publicKey);
  return { gram: { w5: both.w5, v4r2: both.v4r2 } };
}
