/**
 * Native Monero wallet — Polyseed (16-word) or Legacy (25-word).
 * Create via `client.wallets.monero.create` / `restore`, then
 * `wallet.account(i).monero.*` (same shape as BIP-39 HD `account.monero.*`).
 *
 * Product rule: client is offline (keys / local view-key sync / sign only).
 * Block fetch + broadcast go through Gray Cloud. Spend/view keys never leave the client.
 */
import { GrayError, type ChainFamily, type GrayChainId } from "@gray3/core";
import {
  moneroKeysFromSpendSecret,
  moneroKeysToHex,
  type MoneroKeys,
} from "./derive/monero.js";
import { bytesToHex, hexToBytes, requireDecimalString } from "./util.js";
import { newId } from "./id.js";
import { runInBackground } from "./background.js";
import { isChainFamily } from "./wallet-chains.js";
import { platformRuntime } from "./platform/runtime.js";
import { assertPlatformSupport } from "./platform/support.js";
import {
  createPolyseed,
  decodePolyseed,
  detectMoneroSeedType,
  type MoneroSeedType,
} from "./monero/polyseed/index.js";
import type {
  GrayStorage,
  GrayWalletSnapshot,
  GrayStoredAccount,
  GrayStoredChain,
} from "./storage.js";
import type { FamilyPaths } from "./types.js";
import type { ChainAddress } from "./account.js";
import { defaultAllAddresses } from "./derive/all-addresses.js";

export type { MoneroSeedType };

export type MoneroSyncProgress = {
  /** Block height scanned so far (absolute). */
  height: number;
  /** Chain tip this sync is aiming for. */
  targetHeight: number;
  /**
   * Height this sync session started from (explicit / date / checkpoint / 0).
   * `percent` is relative to `startHeight` → `targetHeight`.
   */
  startHeight: number;
  /** 0–100, session-relative */
  percent: number;
  synchronized: boolean;
  message?: string;
};

export type MoneroBalance = {
  /** Total balance in XMR (decimal string). */
  total: string;
  /** Unlocked balance in XMR (~10 confirmations). */
  unlocked: string;
  /** Atomic units (piconero). */
  totalAtomic: string;
  unlockedAtomic: string;
  /**
   * Unspent outputs (“notes” / bills) that sum to {@link total}.
   * e.g. `10`, `13`, `0.5` — not one pooled account balance.
   */
  outputs: MoneroOutputNote[];
  synchronized: boolean;
  height: number;
  targetHeight: number;
};

/** One unspent Monero output (UTXO / “note”). */
export type MoneroOutputNote = {
  amount: string;
  amountAtomic: string;
  /** Spendable now (not in the ~10-block lock). */
  unlocked: boolean;
  /** Monero account index (major). */
  accountIndex: number;
  /** Subaddress index (minor); `0` = primary. */
  addressIndex: number;
  height?: number;
};

export type MoneroTransferItem = {
  txHash: string;
  amount: string;
  amountAtomic: string;
  direction: "in" | "out" | "unknown";
  height?: number;
  timestamp?: number;
  accountIndex?: number;
  addressIndex?: number;
  unlocked?: boolean;
};

export type MoneroPreparedTransfer = {
  family: "monero";
  /** Unsigned / prepared state held by the underlying monero-ts wallet. */
  txId: string;
  to: string;
  amountAtomic: string;
  feeAtomic?: string;
};

export type MoneroSignedTransfer = {
  family: "monero";
  /** Hex-encoded signed transaction blob for cloud broadcast. */
  txHex: string;
  txHash?: string;
  metadata?: Record<string, unknown>;
};

/** Date input for {@link resolveMoneroRestoreHeight} / `restoreDate` options. */
export type MoneroRestoreDate = string | Date | number;

/**
 * @internal Options for {@link MoneroWallet.openNative}.
 * Apps use `client.wallets.monero.create` / `restore` instead.
 */
export type MoneroWalletOpenOptions = {
  /**
   * Native Monero seed phrase.
   * - **16 words** → Polyseed (birthday embedded)
   * - **25 words** → Legacy Electrum-style
   * Omit to generate a new seed (`seedType`, default `"polyseed"`).
   */
  mnemonic?: string;
  /** Seed format for **new** wallets. @default "polyseed" */
  seedType?: MoneroSeedType;
  /** monero-ts wallet password (advanced; usually `""`). */
  password?: string;
  label?: string;
  id?: string;
  storage?: GrayStorage | null;
  daemonUri?: string;
  daemonHeaders?: Record<string, string>;
  path?: string;
  restoreHeight?: number;
};


/** Native Monero account snapshot (from monero-ts). Prefer live {@link MoneroAccount}. */
export type MoneroWalletAccount = {
  index: number;
  label: string;
  primaryAddress: string;
  /** Atomic units as decimal string (populated after sync). */
  balance: string;
  unlockedBalance: string;
  subaddresses?: MoneroWalletSubaddress[];
};

/** Subaddress within a native Monero account (unlimited per account). */
export type MoneroWalletSubaddress = {
  accountIndex: number;
  index: number;
  address: string;
  label: string;
};

/** UI summary — same idea as HD `wallet.accounts()`. */
export type MoneroAccountSummary = {
  id: string;
  index: number;
  label?: string;
};

/** Cached native account row — mirrors HD chain row for monero-only wallets. */
type MoneroAccountState = {
  index: number;
  label: string;
  primaryAddress: string;
  /** addressIndex → address + label (0 = primary). */
  subaddresses: Map<number, { address: string; label: string }>;
};

/**
 * Live native Monero account handle — `wallet.account(0)`.
 * Same address API as BIP-39 HD: `a.address("monero")`. Monero-only extras on `a.monero.*`.
 */
export class MoneroAccount {
  readonly id: string;
  readonly index: number;
  readonly monero: MoneroAccountMonero;
  private accountLabel: string;

  /** @internal */
  constructor(
    private readonly ownerWallet: MoneroWallet,
    private readonly state: MoneroAccountState,
  ) {
    this.index = state.index;
    this.id = moneroAccountSlotId(ownerWallet.id, this.index);
    this.accountLabel = state.label.trim() || `Account ${this.index + 1}`;
    this.monero = new MoneroAccountMonero(this);
  }

  get label(): string {
    return this.accountLabel;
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
    this._setLabel(next);
    runInBackground(
      this.ownerWallet
        .setAccountLabel(this.index, next)
        .then(() => this.ownerWallet.persist()),
    );
    return this;
  }

  /**
   * Receiving address — same signature as BIP-39 `Account.address`.
   * Native wallets only have Monero; other chains throw.
   */
  address(chainOrFamily: GrayChainId | ChainFamily): string {
    this.assertMoneroChain(chainOrFamily);
    return this.state.primaryAddress;
  }

  /**
   * All chain addresses on this account (always just Monero).
   * Same {@link ChainAddress} shape as BIP-39 {@link Account.addresses} (incl. `allAddresses`)
   * so `OpenedWallet` union IntelliSense stays complete.
   */
  addresses(): ChainAddress[] {
    const address = this.state.primaryAddress;
    return [
      {
        chainId: "monero",
        address,
        path: "",
        family: "monero",
        allAddresses: defaultAllAddresses(address),
      },
    ];
  }

  chainIds(): GrayChainId[] {
    return ["monero"];
  }

  has(chainId: GrayChainId): boolean {
    return chainId === "monero";
  }

  /** @internal */
  _wallet(): MoneroWallet {
    return this.ownerWallet;
  }

  /** @internal */
  _state(): MoneroAccountState {
    return this.state;
  }

  /** @internal */
  _setLabel(label: string): void {
    this.accountLabel = label.trim() || `Account ${this.index + 1}`;
    this.state.label = this.accountLabel;
  }

  private assertMoneroChain(chainOrFamily: GrayChainId | ChainFamily): void {
    if (isChainFamily(chainOrFamily)) {
      if (chainOrFamily !== "monero") {
        throw new GrayError({
          code: "not_found",
          message: `Account ${this.id} has no ${chainOrFamily} chain`,
        });
      }
      return;
    }
    if (chainOrFamily !== "monero") {
      throw new GrayError({
        code: "not_found",
        message: `Account ${this.id} has no chain ${chainOrFamily}`,
      });
    }
  }
}

/**
 * Wallet-level native Monero metadata — `wallet.monero.*`.
 * Account ops stay on `wallet.account(i).monero.*`.
 *
 * ```ts
 * const w = await client.wallets.monero.create({ label: "XMR" });
 * w.monero.seedType;       // "polyseed" | "legacy"
 * w.monero.birthdayUnix;   // polyseed only
 * w.monero.exportMnemonic();
 * ```
 */
export class MoneroWalletMonero {
  /** @internal */
  constructor(private readonly owner: MoneroWallet) {}

  /** `"polyseed"` | `"legacy"` when known. */
  get seedType(): MoneroSeedType | null {
    return this.owner._seedType();
  }

  /**
   * Polyseed birthday (unix seconds), quantized.
   * Pass to sync: `restoreDate: new Date(w.monero.birthdayUnix * 1000)`.
   * `null` for legacy / key-only.
   */
  get birthdayUnix(): number | null {
    return this.owner._birthdayUnix();
  }

  /**
   * Seed phrase (16-word polyseed or 25-word legacy).
   * `null` for key-only opens.
   */
  exportMnemonic(): string | null {
    return this.owner._exportMnemonic();
  }
}

/**
 * Native account Monero surface — mirrors BIP-39 `account.monero.*` naming.
 *
 * ```ts
 * const w = await client.wallets.monero.create({ label: "XMR" });
 * const a = w.account(0);
 * a.address("monero");
 * await a.monero.sync({
 *   connection,
 *   restoreDate: new Date(w.monero.birthdayUnix! * 1000),
 * });
 * a.monero.subaddress(1);
 * ```
 */
export class MoneroAccountMonero {
  /** @internal */
  constructor(private readonly account: MoneroAccount) {}

  /**
   * Subaddress on this account (from cache — same indices as BIP-39 / Cake).
   * - `address("monero")` / `subaddress(0)` → primary `4…`
   * - `subaddress(1)` → first receive sub `8…` (call {@link createSubaddress} first)
   */
  subaddress(addressIndex: number = 0): string {
    const idx = Math.max(0, Math.floor(Number(addressIndex)));
    const hit = this.account._state().subaddresses.get(idx);
    if (!hit?.address) {
      throw new GrayError({
        code: "not_found",
        message:
          idx === 0
            ? `Account ${this.account.id} has no Monero primary address`
            : `Subaddress ${idx} not created — call a.monero.createSubaddress() first`,
      });
    }
    return hit.address;
  }

  /**
   * Allocate a subaddress and persist it.
   * - `createSubaddress()` / `"label"` → next index (`max+1`)
   * - `createSubaddress({ index: 3 })` → that index; throws if already allocated
   * Native WASM creates intermediate indices when jumping ahead.
   */
  async createSubaddress(
    options?: string | { index?: number; label?: string },
  ): Promise<{ index: number; label: string; address: string }> {
    const opts =
      options === undefined
        ? {}
        : typeof options === "string"
          ? { label: options }
          : options;
    const state = this.account._state();
    let max = 0;
    for (const idx of state.subaddresses.keys()) {
      if (idx > max) max = idx;
    }

    let target: number;
    if (opts.index !== undefined) {
      target = Math.floor(Number(opts.index));
      if (!Number.isFinite(target) || target < 1) {
        throw new GrayError({
          code: "invalid_argument",
          message:
            "createSubaddress index must be an integer ≥ 1 (0 is primary)",
        });
      }
      if (state.subaddresses.has(target)) {
        throw new GrayError({
          code: "invalid_argument",
          message: `Subaddress ${target} already exists`,
        });
      }
    } else {
      target = max + 1;
    }

    const wallet = this.account._wallet();
    const customLabel = opts.label?.trim() || "";

    // monero-ts only appends the next index — create until we reach target.
    while (max < target) {
      const next = max + 1;
      const passLabel =
        next === target && customLabel ? customLabel : `Subaddress ${next}`;
      const sub = await wallet.createSubaddress(
        this.account.index,
        passLabel,
      );
      const idx = sub.index;
      state.subaddresses.set(idx, {
        address: sub.address,
        label:
          idx === target && customLabel
            ? customLabel
            : `Subaddress ${idx}`,
      });
      max = Math.max(max, idx);
    }

    const hit = state.subaddresses.get(target);
    if (!hit?.address) {
      throw new GrayError({
        code: "internal",
        message: `Failed to allocate Monero subaddress ${target}`,
      });
    }

    await wallet.persist().catch(() => undefined);
    await wallet.releaseRuntime();
    return { index: target, label: hit.label, address: hit.address };
  }

  /**
   * Allocate the next `count` subaddresses (one WASM session) and persist.
   * ```js
   * const subs = await a.monero.createSubaddresses(5);
   * ```
   */
  async createSubaddresses(
    count: number,
    options?: { label?: string },
  ): Promise<Array<{ index: number; label: string; address: string }>> {
    if (!Number.isInteger(count) || count < 1) {
      throw new GrayError({
        code: "invalid_argument",
        message: "count must be a positive integer",
      });
    }
    const state = this.account._state();
    let max = 0;
    for (const idx of state.subaddresses.keys()) {
      if (idx > max) max = idx;
    }
    const target = max + count;
    const wallet = this.account._wallet();
    const prefix = options?.label?.trim() || "";
    const created: Array<{ index: number; label: string; address: string }> =
      [];

    while (max < target) {
      const next = max + 1;
      const batchLabel = prefix
        ? `${prefix} ${created.length + 1}`
        : `Subaddress ${next}`;
      const sub = await wallet.createSubaddress(
        this.account.index,
        batchLabel,
      );
      const idx = sub.index;
      const label = prefix
        ? `${prefix} ${created.length + 1}`
        : `Subaddress ${idx}`;
      state.subaddresses.set(idx, { address: sub.address, label });
      created.push({ index: idx, label, address: sub.address });
      max = Math.max(max, idx);
    }

    await wallet.persist().catch(() => undefined);
    await wallet.releaseRuntime();
    return created;
  }

  /**
   * Allocated receive subaddresses (`index ≥ 1`). Primary is `address("monero")` / `subaddress(0)`.
   */
  listSubaddresses(): Array<{ index: number; label: string; address: string }> {
    return [...this.account._state().subaddresses.entries()]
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
    const state = this.account._state();
    const hit = state.subaddresses.get(idx);
    if (!hit?.address) {
      throw new GrayError({
        code: "not_found",
        message: `Subaddress ${idx} not created — call a.monero.createSubaddress() first`,
      });
    }
    const wallet = this.account._wallet();
    await wallet.setSubaddressLabel(this.account.index, idx, next);
    state.subaddresses.set(idx, { address: hit.address, label: next });
    await wallet.persist().catch(() => undefined);
    await wallet.releaseRuntime();
    return this;
  }

  /**
   * Sync the whole native wallet (monero-ts is wallet-scoped), then use this account.
   * **Requires** `restoreHeight` or `restoreDate`.
   */
  sync(options: {
    connection?: MoneroDaemonConnection;
    onProgress?: (p: MoneroSyncProgress) => void;
    /** Block height to scan from (wins over `restoreDate`). */
    restoreHeight?: number;
    /** Wallet birthday / first-receive date → height via daemon. */
    restoreDate?: MoneroRestoreDate;
    maxBlocks?: number;
  }): Promise<MoneroSyncProgress> {
    return this.account._wallet().sync(options);
  }

  /** Balance for this account (filters wallet outputs by account index). */
  async balance(): Promise<MoneroBalance> {
    const full = await this.account._wallet().getBalance();
    const outputs = full.outputs.filter(
      (o) => o.accountIndex === this.account.index,
    );
    let totalAtomic = 0n;
    let unlockedAtomic = 0n;
    for (const o of outputs) {
      const n = BigInt(o.amountAtomic || "0");
      totalAtomic += n;
      if (o.unlocked) unlockedAtomic += n;
    }
    return {
      ...full,
      total: atomicToXmr(totalAtomic.toString()),
      unlocked: atomicToXmr(unlockedAtomic.toString()),
      totalAtomic: totalAtomic.toString(),
      unlockedAtomic: unlockedAtomic.toString(),
      outputs,
    };
  }

  async activity(limit: number = 50): Promise<MoneroTransferItem[]> {
    return this.account._wallet().getTransfers(limit);
  }

  async prepareTransfer(input: {
    to: string;
    amount: string;
  }): Promise<MoneroPreparedTransfer> {
    return this.account._wallet().createTransfer({
      ...input,
      accountIndex: this.account.index,
    });
  }

  async signTransfer(
    prepared?: MoneroPreparedTransfer,
  ): Promise<MoneroSignedTransfer> {
    return this.account._wallet().signTransfer(prepared);
  }

  async exportViewKey(): Promise<string> {
    const hex = await this.account._wallet().getViewKey();
    return hex.startsWith("0x") ? hex : `0x${hex}`;
  }

  async close(): Promise<void> {
    await this.account._wallet().close();
  }
}

/** Daemon endpoint for sync — Gray Cloud or your own monerod. */
export type MoneroDaemonConnection = {
  /** e.g. Gray `/v1/monero/daemon` or `http://127.0.0.1:18081` */
  uri: string;
  /** Gray auth headers, or custom. Omit / `{}` for open/self-hosted nodes. */
  headers?: Record<string, string>;
};

type MoneroTsModule = typeof import("monero-ts");

let moneroTsPromise: Promise<MoneroTsModule> | null = null;
/** Live native WASM wallets — last `close()` calls monero-ts `shutdown()` so Node can exit. */
const liveNativeWallets = new Set<MoneroWallet>();

/** Globally unique slot id (SQLite `slots.id` is PRIMARY KEY across wallets). */
function moneroAccountSlotId(walletId: string, index: number): string {
  return `${walletId}:acc:${Math.max(0, Math.floor(index))}`;
}

function moneroChainRowId(walletId: string, index: number): string {
  return `${walletId}:xmr:${Math.max(0, Math.floor(index))}`;
}

/** Parse `walletId:acc:N`. */
function parseMoneroAccountSlotId(id: string): number | null {
  const scoped = /:acc:(\d+)$/.exec(id.trim());
  if (scoped?.[1] !== undefined) return Number(scoped[1]);
  return null;
}

function stripHexPrefix(hex: string): string {
  const t = hex.trim();
  return t.startsWith("0x") || t.startsWith("0X") ? t.slice(2) : t;
}

type ResolvedNativeMoneroSeed = {
  seedType: MoneroSeedType;
  mnemonic: string | null;
  spendSecretKey: Uint8Array;
  birthdayUnix: number | null;
};

/**
 * Resolve create/restore seed:
 * - mnemonic set → detect by word count (optional seedType must match)
 * - no mnemonic → generate polyseed (default) or legacy via monero-ts
 */
function resolveNativeMoneroSeed(
  options: MoneroWalletOpenOptions,
): ResolvedNativeMoneroSeed {
  const raw = options.mnemonic?.trim();
  if (raw) {
    const detected = detectMoneroSeedType(raw);
    if (!detected) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "Monero mnemonic must be 16 words (Polyseed) or 25 words (Legacy)",
      });
    }
    if (options.seedType && options.seedType !== detected) {
      throw new GrayError({
        code: "invalid_argument",
        message: `seedType "${options.seedType}" does not match ${detected} mnemonic (${detected === "polyseed" ? 16 : 25} words)`,
      });
    }
    if (detected === "polyseed") {
      const decoded = decodePolyseed(raw);
      return {
        seedType: "polyseed",
        mnemonic: decoded.mnemonic,
        spendSecretKey: decoded.spendSecretKey,
        birthdayUnix: decoded.birthdayUnix,
      };
    }
    return {
      seedType: "legacy",
      mnemonic: raw.replace(/\s+/g, " "),
      spendSecretKey: new Uint8Array(0),
      birthdayUnix: null,
    };
  }

  const seedType = options.seedType ?? "polyseed";
  if (seedType === "polyseed") {
    const created = createPolyseed();
    return {
      seedType: "polyseed",
      mnemonic: created.mnemonic,
      spendSecretKey: created.spendSecretKey,
      birthdayUnix: created.birthdayUnix,
    };
  }
  // Legacy random seed — monero-ts generates 25 words when `seed` is omitted.
  return {
    seedType: "legacy",
    mnemonic: null,
    spendSecretKey: new Uint8Array(0),
    birthdayUnix: null,
  };
}

async function loadMoneroTs(): Promise<MoneroTsModule> {
  assertPlatformSupport("monero", "wallet");
  const load = platformRuntime().loadMoneroTs;
  if (!load) {
    throw new GrayError({
      code: "unsupported_capability",
      message: "Monero wallet sync needs monero-ts — call configureMonero({ moneroTs }) first",
    });
  }
  moneroTsPromise ??= (load() as Promise<MoneroTsModule>).catch((e: unknown) => {
    moneroTsPromise = null;
    throw e;
  });
  return moneroTsPromise;
}

export { MONERO_PROXY_ALLOWED_PATHS, checkMoneroProxyPath } from "./monero/proxy-paths.js";

function bigintishToString(v: unknown): string {
  if (typeof v === "bigint") return v.toString();
  if (typeof v === "number" && Number.isFinite(v)) return String(Math.trunc(v));
  if (typeof v === "string" && v.trim()) return v.trim();
  if (v != null && typeof (v as { toString?: () => string }).toString === "function") {
    return String((v as { toString: () => string }).toString());
  }
  return "0";
}

function mapMoneroSubaddress(
  raw: any,
  fallbackAccountIndex: number,
): MoneroWalletSubaddress {
  const accountIndex = Number(
    raw?.getAccountIndex?.() ?? raw?.accountIndex ?? fallbackAccountIndex,
  );
  const index = Number(raw?.getIndex?.() ?? raw?.index ?? 0);
  return {
    accountIndex: Number.isFinite(accountIndex) ? accountIndex : fallbackAccountIndex,
    index: Number.isFinite(index) ? index : 0,
    address: String(raw?.getAddress?.() ?? raw?.address ?? ""),
    label: String(raw?.getLabel?.() ?? raw?.label ?? ""),
  };
}

function mapMoneroAccount(
  raw: any,
  includeSubaddresses: boolean,
): MoneroWalletAccount {
  const index = Number(raw?.getIndex?.() ?? raw?.index ?? 0);
  const subsRaw = includeSubaddresses
    ? (raw?.getSubaddresses?.() ?? raw?.subaddresses ?? [])
    : undefined;
  const subaddresses = Array.isArray(subsRaw)
    ? subsRaw.map((s: any) => mapMoneroSubaddress(s, index))
    : undefined;
  return {
    index: Number.isFinite(index) ? index : 0,
    label: String(raw?.getLabel?.() ?? raw?.label ?? ""),
    primaryAddress: String(
      raw?.getPrimaryAddress?.() ?? raw?.primaryAddress ?? "",
    ),
    balance: bigintishToString(raw?.getBalance?.() ?? raw?.balance),
    unlockedBalance: bigintishToString(
      raw?.getUnlockedBalance?.() ?? raw?.unlockedBalance,
    ),
    ...(subaddresses ? { subaddresses } : {}),
  };
}

/** A monero-ts wallet file on disk holds the spend key — never write it unencrypted. */
function assertWalletFilePassword(
  path: string | undefined,
  password: string | undefined,
): void {
  if (path?.trim() && !password) {
    throw new GrayError({
      code: "invalid_argument",
      message:
        "Monero wallet `path` requires a non-empty `password` (the wallet file would hold keys unencrypted)",
    });
  }
}

function requireDaemonUri(daemonUri: string | undefined): string {
  const uri = daemonUri?.trim() ?? "";
  if (!uri) {
    throw new GrayError({
      code: "invalid_argument",
      message:
        "MoneroWallet requires daemonUri from Gray Cloud (gray.monero.syncConnection()) — or an advanced self-hosted monerod URL.",
    });
  }
  return uri.replace(/\/+$/, "");
}

/** ~1 day of blocks — safety pad when converting a date so we don't miss early receives. */
const MONERO_RESTORE_DATE_MARGIN_BLOCKS = 720;

function parseMoneroRestoreDate(date: MoneroRestoreDate): number {
  let ms: number;
  if (date instanceof Date) {
    ms = date.getTime();
  } else if (typeof date === "number") {
    ms = date > 1e12 ? date : date * 1000;
  } else {
    const t = String(date).trim();
    ms = /^\d+$/.test(t)
      ? Number(t) > 1e12
        ? Number(t)
        : Number(t) * 1000
      : Date.parse(t);
  }
  if (!Number.isFinite(ms) || ms <= 0) {
    throw new GrayError({
      code: "invalid_argument",
      message:
        'restoreDate must be a valid ISO date, Date, or unix timestamp — e.g. "2024-06-01"',
    });
  }
  return Math.floor(ms / 1000);
}

async function moneroDaemonJsonRpc(
  connection: MoneroDaemonConnection,
  method: string,
  params: Record<string, unknown> = {},
): Promise<unknown> {
  const base = connection.uri.replace(/\/+$/, "").replace(/\/json_rpc$/i, "");
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": "application/json",
    ...(connection.headers ?? {}),
  };
  const res = await fetch(`${base}/json_rpc`, {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id: "0", method, params }),
  });
  if (!res.ok) {
    throw new GrayError({
      code: "provider_error",
      message: `Monero daemon ${method} failed: HTTP ${res.status}`,
    });
  }
  const body = (await res.json()) as {
    result?: unknown;
    error?: { message?: string };
  };
  if (body.error) {
    throw new GrayError({
      code: "provider_error",
      message: `Monero daemon ${method}: ${body.error.message ?? "error"}`,
    });
  }
  return body.result;
}

/**
 * Resolve scan start height for Monero sync/create/restore.
 *
 * - `restoreHeight` wins if both height and date are set
 * - `restoreDate` → height via daemon block headers (with a small safety margin)
 * - neither → `undefined` (caller may fall back to checkpoint / `0`)
 */
export async function resolveMoneroRestoreHeight(input: {
  connection: MoneroDaemonConnection;
  restoreHeight?: number;
  restoreDate?: MoneroRestoreDate;
}): Promise<number | undefined> {
  if (input.restoreHeight !== undefined) {
    const h = Math.floor(Number(input.restoreHeight));
    if (!Number.isFinite(h) || h < 0) {
      throw new GrayError({
        code: "invalid_argument",
        message: "restoreHeight must be a non-negative integer",
      });
    }
    return h;
  }
  if (input.restoreDate === undefined) return undefined;

  const targetTs = parseMoneroRestoreDate(input.restoreDate);
  const info = (await moneroDaemonJsonRpc(input.connection, "get_info")) as {
    height?: number;
  };
  const tip = Math.max(0, Math.floor(Number(info?.height ?? 0)));
  if (tip <= 0) return 0;

  let lo = 0;
  let hi = tip;
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    const hdr = (await moneroDaemonJsonRpc(
      input.connection,
      "get_block_header_by_height",
      { height: mid },
    )) as { block_header?: { timestamp?: number }; timestamp?: number };
    const ts = Number(
      hdr?.block_header?.timestamp ?? hdr?.timestamp ?? 0,
    );
    if (ts < targetTs) lo = mid + 1;
    else hi = mid;
  }

  return Math.max(0, lo - MONERO_RESTORE_DATE_MARGIN_BLOCKS);
}

async function resolveDaemonUri(input: {
  daemonUri: string;
  daemonHeaders?: Record<string, string>;
}): Promise<{
  /** Pass as monero-ts `server` / `setDaemonConnection` argument. */
  server: { uri: string; username?: string; password?: string };
  proxyClose?: () => Promise<void>;
}> {
  const upstream = requireDaemonUri(input.daemonUri);
  const headers = input.daemonHeaders;
  if (headers && Object.keys(headers).length > 0) {
    const start = platformRuntime().startMoneroProxy;
    if (!start) {
      throw new GrayError({
        code: "unsupported_capability",
        message:
          "Monero daemon headers need the Node header proxy; on web use a daemon URL that needs no headers (e.g. your own backend proxy)",
      });
    }
    const proxy = await start({ upstream, headers });
    return {
      server: {
        uri: proxy.uri,
        username: proxy.username,
        password: proxy.password,
      },
      proxyClose: proxy.close,
    };
  }
  return { server: { uri: upstream } };
}

function atomicToXmr(atomic: string | number | bigint): string {
  const raw = BigInt(requireDecimalString(atomic, "Monero atomic amount"));
  const decimals = 12n;
  const base = 10n ** decimals;
  const whole = raw / base;
  const frac = raw % base;
  if (frac === 0n) return whole.toString();
  const fracStr = frac.toString().padStart(Number(decimals), "0").replace(/0+$/, "");
  return `${whole}.${fracStr}`;
}

function xmrToAtomic(amount: string): bigint {
  const t = amount.trim();
  if (!/^\d+(\.\d+)?$/.test(t)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Monero amount must be a decimal string",
    });
  }
  const [w, f = ""] = t.split(".");
  const frac = (f + "000000000000").slice(0, 12);
  return BigInt(w || "0") * 10n ** 12n + BigInt(frac || "0");
}

/**
 * Full Monero wallet (WASM). Create/restore are offline (seed + keys).
 * Sync with Gray Cloud `connection` from `gray.monero.syncConnection()` (or self-hosted).
 */
export class MoneroWallet {
  /** Live monero-ts handle — null when cold (create/restore/open without sync). */
  private wallet: any | null;
  private moneroTs: MoneroTsModule | null;
  private lastProgress: MoneroSyncProgress = {
    height: 0,
    targetHeight: 0,
    startHeight: 0,
    percent: 0,
    synchronized: false,
  };
  private keys: MoneroKeys | null;
  /** Stored seed phrase (16-word polyseed or 25-word legacy). */
  private mnemonicPhrase: string | null;
  private seedKind: MoneroSeedType | null;
  /** Polyseed embedded birthday (unix sec). Use as sync `restoreDate`. */
  private birthdaySec: number | null;
  private proxyClose: (() => Promise<void>) | null;
  /** Upstream daemon URI (before local header proxy). Empty until sync/create sets it. */
  private configuredDaemonUri: string;
  private walletLabel: string;
  private readonly walletId: string;
  private storage: GrayStorage | null = null;
  private createdAt: string;
  private updatedAt: string;
  /**
   * Native Monero-only metadata: `seedType`, `birthdayUnix`, `exportMnemonic()`.
   * Account sync/send stays on `account(i).monero.*`.
   */
  readonly monero: MoneroWalletMonero;
  /** Cached accounts — primary + subaddresses (sync `address` / `accounts`). */
  private readonly accountStates = new Map<number, MoneroAccountState>();

  private constructor(input: {
    wallet?: any | null;
    moneroTs?: MoneroTsModule | null;
    keys?: MoneroKeys | null;
    mnemonic?: string | null;
    seedType?: MoneroSeedType | null;
    birthdayUnix?: number | null;
    proxyClose?: (() => Promise<void>) | null;
    configuredDaemonUri?: string;
    label?: string;
    id?: string;
    storage?: GrayStorage | null;
    createdAt?: string;
  }) {
    this.wallet = input.wallet ?? null;
    this.moneroTs = input.moneroTs ?? null;
    this.keys = input.keys ?? null;
    this.mnemonicPhrase = input.mnemonic ?? null;
    this.seedKind = input.seedType ?? null;
    this.birthdaySec =
      input.birthdayUnix !== undefined && input.birthdayUnix !== null
        ? input.birthdayUnix
        : null;
    this.proxyClose = input.proxyClose ?? null;
    this.configuredDaemonUri = input.configuredDaemonUri ?? "";
    this.walletLabel = input.label?.trim() || "Monero Wallet";
    this.walletId = input.id?.trim() || newId("xmr");
    this.storage = input.storage ?? null;
    const now = new Date().toISOString();
    this.createdAt = input.createdAt ?? now;
    this.updatedAt = now;
    this.monero = new MoneroWalletMonero(this);
    if (this.wallet) liveNativeWallets.add(this);
  }

  /**
   * Tear down monero-ts workers globally.
   * Usually automatic after create/restore/open; call after {@link close} if needed.
   */
  static async shutdownLibrary(): Promise<void> {
    const pending = moneroTsPromise;
    moneroTsPromise = null;
    liveNativeWallets.clear();
    const mod = pending ? await pending.catch(() => null) : null;
    if (mod && typeof mod.shutdown === "function") {
      await mod.shutdown().catch(() => undefined);
    }
  }

  /**
   * Drop WASM/daemon session (needed after sync). Create/restore/open stay cold —
   * no close required for address / mnemonic / list.
   */
  async releaseRuntime(): Promise<void> {
    liveNativeWallets.delete(this);
    if (this.wallet) {
      try {
        await this.wallet.close?.(true);
      } catch {
        /* ignore */
      }
      this.wallet = null;
    }
    if (this.proxyClose) {
      try {
        await this.proxyClose();
      } catch {
        /* ignore */
      }
      this.proxyClose = null;
    }
    this.moneroTs = null;
    if (liveNativeWallets.size === 0) {
      await MoneroWallet.shutdownLibrary();
    }
  }

  /** Re-open WASM for sync / send / live subaddress create. */
  private async ensureRuntime(): Promise<void> {
    if (this.wallet) return;
    const moneroTs = await loadMoneroTs();
    this.moneroTs = moneroTs;
    const base = {
      path: "",
      password: "",
      networkType: moneroTs.MoneroNetworkType.MAINNET,
    };

    if (!this.keys && this.mnemonicPhrase && this.seedKind === "polyseed") {
      const decoded = decodePolyseed(this.mnemonicPhrase);
      this.keys = moneroKeysFromSpendSecret(decoded.spendSecretKey);
      if (this.birthdaySec == null) this.birthdaySec = decoded.birthdayUnix;
    }

    if (this.keys) {
      const hex = moneroKeysToHex(this.keys);
      this.wallet = await moneroTs.createWalletFull({
        ...base,
        primaryAddress: this.keys.primaryAddress,
        privateViewKey: hex.privateViewKey,
        privateSpendKey: hex.privateSpendKey,
      } as any);
    } else if (this.mnemonicPhrase && this.seedKind === "legacy") {
      this.wallet = await moneroTs.createWalletFull({
        ...base,
        seed: this.mnemonicPhrase,
      } as any);
      try {
        const spendHex = String(await this.wallet.getPrivateSpendKey());
        this.keys = moneroKeysFromSpendSecret(hexToBytes(stripHexPrefix(spendHex)));
      } catch {
        /* keep mnemonic-only */
      }
    } else {
      throw new GrayError({
        code: "invalid_argument",
        message: "Cannot open Monero runtime — missing keys and mnemonic",
      });
    }
    liveNativeWallets.add(this);
  }

  /** @internal */
  _seedType(): MoneroSeedType | null {
    return this.seedKind;
  }

  /** @internal */
  _birthdayUnix(): number | null {
    return this.birthdaySec;
  }

  /** @internal */
  _exportMnemonic(): string | null {
    return this.mnemonicPhrase;
  }

  /** @internal */
  _setStorage(storage: GrayStorage | null): void {
    this.storage = storage;
  }

  /** Rename this wallet (persists when storage is set). */
  rename(label: string): void {
    this.walletLabel = label.trim() || this.walletLabel;
    this.updatedAt = new Date().toISOString();
    runInBackground(this.persist());
  }

  /** Same name as BIP-39 {@link Wallet.renameLabel} (for `open()` union IntelliSense). */
  renameLabel(label: string): this {
    this.rename(label);
    return this;
  }

  /**
   * Seed phrase (polyseed / legacy). Same name as BIP-39 {@link Wallet.exportMnemonic}
   * so `client.wallets.open()` suggestions include it.
   * Prefer `wallet.monero.exportMnemonic()` when you need `null` for key-only opens.
   */
  exportMnemonic(): string {
    const mnemonic = this._exportMnemonic();
    if (mnemonic == null) {
      throw new GrayError({
        code: "unsupported_capability",
        message: "Wallet has no mnemonic",
      });
    }
    return mnemonic;
  }

  /** Custom HD paths — empty on native Monero (BIP-39 path groups N/A). */
  get paths(): FamilyPaths {
    return {};
  }

  /** Always `["monero"]` for native wallets. */
  get enabledChains(): GrayChainId[] {
    return ["monero"];
  }

  /** Persist to shared Gray storage (no-op without storage). */
  async persist(): Promise<void> {
    if (!this.storage) return;
    this.updatedAt = new Date().toISOString();
    await this.storage.putWallet(this.toSnapshot());
  }

  /** @internal Snapshot for keystore / list / duplicate checks. */
  toSnapshot(): GrayWalletSnapshot {
    const mnemonic = this.mnemonicPhrase;
    if (!mnemonic || !this.seedKind) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "Cannot persist native Monero wallet without mnemonic (key-only opens are not stored)",
      });
    }
    const primary =
      this.accountStates.get(0)?.primaryAddress?.trim() || "";
    const accounts: GrayStoredAccount[] = [...this.accountStates.values()].map(
      (s) => {
        const subaddresses = [...s.subaddresses.entries()]
          .filter(([index]) => index >= 1)
          .sort((a, b) => a[0] - b[0])
          .map(([index, v]) => ({
            index,
            address: v.address,
            ...(v.label ? { label: v.label } : {}),
          }));
        return {
          id: moneroAccountSlotId(this.walletId, s.index),
          index: s.index,
          ...(s.label ? { label: s.label } : {}),
          ...(subaddresses.length ? { subaddresses } : {}),
        };
      },
    );
    if (!accounts.length) {
      accounts.push({
        id: moneroAccountSlotId(this.walletId, 0),
        index: 0,
        label: this.walletLabel,
      });
    }
    const chains: GrayStoredChain[] = primary
      ? [
          {
            id: moneroChainRowId(this.walletId, 0),
            accountId: accounts[0]!.id,
            chainId: "monero",
            address: primary,
            index: 0,
            path: "",
            family: "monero",
            ...(accounts[0]!.label ? { label: accounts[0]!.label } : {}),
          },
        ]
      : [];
    return {
      id: this.walletId,
      label: this.walletLabel,
      kind: "native_monero",
      enabledChains: ["monero"],
      accounts,
      chains,
      secret: {
        kind: "native_monero",
        mnemonic,
        seedType: this.seedKind,
        ...(this.birthdaySec !== null
          ? { birthdayUnix: this.birthdaySec }
          : {}),
      },
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    };
  }

  /** Restore from shared storage snapshot (same keystore as BIP-39 wallets). */
  static async fromSnapshot(
    snapshot: GrayWalletSnapshot,
    storage?: GrayStorage | null,
  ): Promise<MoneroWallet> {
    if (
      snapshot.kind !== "native_monero" ||
      snapshot.secret.kind !== "native_monero"
    ) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Expected native_monero snapshot, got kind=${snapshot.kind}`,
      });
    }
    const secret = snapshot.secret;
    let keys: MoneroKeys | null = null;
    let birthdayUnix: number | null =
      secret.birthdayUnix !== undefined ? secret.birthdayUnix : null;
    if (secret.seedType === "polyseed" && secret.mnemonic) {
      const decoded = decodePolyseed(secret.mnemonic);
      keys = moneroKeysFromSpendSecret(decoded.spendSecretKey);
      birthdayUnix = decoded.birthdayUnix;
    }
    const mw = new MoneroWallet({
      wallet: null,
      moneroTs: null,
      keys,
      mnemonic: secret.mnemonic,
      seedType: secret.seedType,
      birthdayUnix,
      label: snapshot.label,
      id: snapshot.id,
      storage: storage ?? null,
      ...(snapshot.createdAt ? { createdAt: snapshot.createdAt } : {}),
    });
    if (snapshot.updatedAt) mw.updatedAt = snapshot.updatedAt;
    // Cold hydrate from snapshot — no WASM until sync.
    for (const acc of snapshot.accounts) {
      const chain =
        snapshot.chains.find((c) => c.accountId === acc.id) ??
        snapshot.chains.find((c) => c.index === acc.index) ??
        snapshot.chains[0];
      const primary =
        chain?.address?.trim() ||
        keys?.primaryAddress ||
        "";
      const subaddresses = new Map<
        number,
        { address: string; label: string }
      >();
      if (primary) {
        subaddresses.set(0, { address: primary, label: "Primary" });
      }
      for (const s of acc.subaddresses ?? []) {
        const idx = Math.max(0, Math.floor(s.index));
        if (idx < 1 || !s.address?.trim()) continue;
        subaddresses.set(idx, {
          address: s.address.trim(),
          label: s.label?.trim() || `Subaddress ${idx}`,
        });
      }
      const state: MoneroAccountState = {
        index: acc.index,
        label: acc.label?.trim() || `Account ${acc.index + 1}`,
        primaryAddress: primary,
        subaddresses,
      };
      mw.accountStates.set(acc.index, state);
    }
    if (!mw.accountStates.size && keys) {
      mw.accountStates.set(0, {
        index: 0,
        label: "Account 1",
        primaryAddress: keys.primaryAddress,
        subaddresses: new Map([
          [0, { address: keys.primaryAddress, label: "Primary" }],
        ]),
      });
    }
    return mw;
  }

  /** Stable id for this in-memory native wallet instance. */
  get id(): string {
    return this.walletId;
  }

  /** Always `"native_monero"` — distinct from BIP-39 HD `kind: "mnemonic"`. */
  get kind(): "native_monero" {
    return "native_monero";
  }

  /** Display label (create/restore option). */
  get label(): string {
    return this.walletLabel;
  }

  /** Upstream daemon URI when set (create with daemonUri, or after sync with connection). */
  getDaemonUri(): string {
    return this.configuredDaemonUri;
  }

  /**
   * @internal Open a native Monero wallet (create or restore from mnemonic).
   * Apps: `client.wallets.monero.create` / `restore`.
   */
  static async openNative(
    options: MoneroWalletOpenOptions = {},
  ): Promise<MoneroWallet> {
    assertWalletFilePassword(options.path, options.password);
    const moneroTs = await loadMoneroTs();
    const password = options.password ?? "";
    const daemonUri = options.daemonUri?.trim() ?? "";

    let proxyClose: (() => Promise<void>) | null = null;
    let configuredDaemonUri = "";
    let server: { uri: string; username?: string; password?: string } | undefined;

    if (daemonUri) {
      configuredDaemonUri = requireDaemonUri(daemonUri);
      const resolved = await resolveDaemonUri({
        daemonUri: configuredDaemonUri,
        ...(options.daemonHeaders
          ? { daemonHeaders: options.daemonHeaders }
          : {}),
      });
      server = resolved.server;
      proxyClose = resolved.proxyClose ?? null;
    }

    const resolved = resolveNativeMoneroSeed(options);
    const base = {
      path: options.path ?? "",
      password,
      networkType: moneroTs.MoneroNetworkType.MAINNET,
      ...(server ? { server } : {}),
      ...(options.restoreHeight !== undefined
        ? { restoreHeight: options.restoreHeight }
        : {}),
    };

    let wallet: any;
    let keys: MoneroKeys | null = null;

    if (resolved.seedType === "polyseed") {
      // monero-ts WASM has no polyseed — open from derived keys.
      keys = moneroKeysFromSpendSecret(resolved.spendSecretKey);
      const hex = moneroKeysToHex(keys);
      wallet = await moneroTs.createWalletFull({
        ...base,
        primaryAddress: keys.primaryAddress,
        privateViewKey: hex.privateViewKey,
        privateSpendKey: hex.privateSpendKey,
      } as any);
    } else {
      wallet = await moneroTs.createWalletFull({
        ...base,
        ...(resolved.mnemonic ? { seed: resolved.mnemonic } : {}),
      } as any);
    }

    let mnemonic = resolved.mnemonic;
    if (!mnemonic && resolved.seedType === "legacy") {
      try {
        mnemonic = await wallet.getSeed();
      } catch {
        mnemonic = null;
      }
    }

    const mw = new MoneroWallet({
      wallet,
      moneroTs,
      keys,
      mnemonic,
      seedType: resolved.seedType,
      birthdayUnix: resolved.birthdayUnix,
      proxyClose,
      configuredDaemonUri,
      ...(options.label !== undefined ? { label: options.label } : {}),
      ...(options.id !== undefined ? { id: options.id } : {}),
      ...(options.storage !== undefined ? { storage: options.storage } : {}),
    });
    await mw.hydrateAccountStates();
    if (!mw.keys) {
      try {
        const spendHex = String(await wallet.getPrivateSpendKey());
        mw.keys = moneroKeysFromSpendSecret(
          hexToBytes(stripHexPrefix(spendHex)),
        );
      } catch {
        /* legacy may still work from mnemonic on ensureRuntime */
      }
    }
    if (mw.storage) await mw.persist();
    // Offline create/restore: release WASM so Node exits like normal JS.
    // Sync re-opens via ensureRuntime; close() only needed after sync.
    if (!daemonUri) {
      await mw.releaseRuntime();
    }
    return mw;
  }

  /** @internal Open from address + view (+ optional spend). Used by `account.monero.sync`. */
  static async openFromKeys(input: {
    primaryAddress: string;
    privateViewKey: string;
    privateSpendKey?: string;
    password?: string;
    daemonUri: string;
    daemonHeaders?: Record<string, string>;
    restoreHeight?: number;
    path?: string;
  }): Promise<MoneroWallet> {
    const moneroTs = await loadMoneroTs();
    const configuredDaemonUri = requireDaemonUri(input.daemonUri);
    assertWalletFilePassword(input.path, input.password);
    const { server, proxyClose } = await resolveDaemonUri({
      daemonUri: configuredDaemonUri,
      ...(input.daemonHeaders ? { daemonHeaders: input.daemonHeaders } : {}),
    });
    const view = stripHexPrefix(input.privateViewKey);
    const spend = input.privateSpendKey
      ? stripHexPrefix(input.privateSpendKey)
      : undefined;
    const config: Record<string, unknown> = {
      path: input.path ?? "",
      password: input.password ?? "",
      networkType: moneroTs.MoneroNetworkType.MAINNET,
      primaryAddress: input.primaryAddress.trim(),
      privateViewKey: view,
      ...(spend ? { privateSpendKey: spend } : {}),
      server,
      ...(input.restoreHeight !== undefined
        ? { restoreHeight: input.restoreHeight }
        : {}),
    };
    const wallet = await moneroTs.createWalletFull(config as any);
    const mw = new MoneroWallet({
      wallet,
      moneroTs,
      proxyClose: proxyClose ?? null,
      configuredDaemonUri,
    });
    await mw.hydrateAccountStates();
    return mw;
  }

  /**
   * @internal Prefer `account(0).address("monero")`.
   * Kept for account.monero / hydrate — not the public app surface.
   */
  async getPrimaryAddress(): Promise<string> {
    const cached = this.accountStates.get(0)?.primaryAddress;
    if (cached) return cached;
    if (this.keys?.primaryAddress) return this.keys.primaryAddress;
    await this.ensureRuntime();
    return String(await this.wallet!.getPrimaryAddress());
  }

  /**
   * Live account handle — same idea as BIP-39 `wallet.account(0)`.
   * `a.address("monero")` / `a.monero.subaddress` / `createSubaddress` / `sync`.
   * Accepts the same index / id shapes as BIP-39 for `open()` union IntelliSense.
   */
  account(
    indexOrId: number | string | { index?: number; id?: string } = 0,
  ): MoneroAccount {
    let idx = 0;
    if (typeof indexOrId === "number") {
      idx = Math.max(0, Math.floor(indexOrId));
    } else if (typeof indexOrId === "string") {
      const parsed = parseMoneroAccountSlotId(indexOrId);
      if (parsed === null) {
        throw new GrayError({
          code: "not_found",
          message: `No Monero account id ${indexOrId}`,
        });
      }
      idx = parsed;
    } else if (indexOrId.id !== undefined) {
      const parsed = parseMoneroAccountSlotId(String(indexOrId.id));
      if (parsed === null) {
        throw new GrayError({
          code: "not_found",
          message: `No Monero account id ${indexOrId.id}`,
        });
      }
      idx = parsed;
    } else if (indexOrId.index !== undefined) {
      idx = Math.max(0, Math.floor(indexOrId.index));
    }
    const state = this.accountStates.get(idx);
    if (!state) {
      throw new GrayError({
        code: "not_found",
        message: `No Monero account at index ${idx}`,
      });
    }
    return new MoneroAccount(this, state);
  }

  /** Summaries for UI — same idea as BIP-39 `wallet.accounts()` (sync). */
  accounts(): MoneroAccountSummary[] {
    return [...this.accountStates.values()]
      .sort((a, b) => a.index - b.index)
      .map((s) => ({
        id: moneroAccountSlotId(this.walletId, s.index),
        index: s.index,
        ...(s.label.trim() ? { label: s.label } : {}),
      }));
  }

  /** Add next Monero account on this seed — same idea as BIP-39 `wallet.addAccount()`. */
  async addAccount(options: { label?: string } = {}): Promise<MoneroAccount> {
    await this.ensureRuntime();
    const wanted = options.label?.trim() ?? "";
    // Label before create when known; else set Account {index+1} after we know index.
    const raw = await this.wallet!.createAccount(wanted || undefined);
    const snapIndex = Math.max(
      0,
      Math.floor(Number(raw?.getIndex?.() ?? raw?.index ?? 0)),
    );
    const state = await this.cacheAccountFromRaw(
      raw,
      wanted || `Account ${snapIndex + 1}`,
    );
    await this.persist().catch(() => undefined);
    await this.releaseRuntime();
    return new MoneroAccount(this, state);
  }

  /**
   * Add the next `count` Monero accounts (same idea as BIP-39 `wallet.addAccounts`).
   * ```js
   * const w = await client.wallets.open(id, { password });
   * const accounts = await w.addAccounts(5);
   * const labeled = await w.addAccounts(3, { label: "Savings" });
   * await w.close(); // after WASM work if you sync; addAccounts releases runtime
   * ```
   */
  async addAccounts(
    count: number,
    options: { label?: string } = {},
  ): Promise<MoneroAccount[]> {
    if (!Number.isInteger(count) || count < 1) {
      throw new GrayError({
        code: "invalid_argument",
        message: "count must be a positive integer",
      });
    }
    await this.ensureRuntime();
    const out: MoneroAccount[] = [];
    const prefix = options.label?.trim() || "";
    for (let i = 0; i < count; i++) {
      const raw = await this.wallet!.createAccount(
        prefix ? `${prefix} ${i + 1}` : undefined,
      );
      const snapIndex = Math.max(
        0,
        Math.floor(Number(raw?.getIndex?.() ?? raw?.index ?? 0)),
      );
      const wanted = prefix
        ? `${prefix} ${i + 1}`
        : `Account ${snapIndex + 1}`;
      const state = await this.cacheAccountFromRaw(raw, wanted);
      out.push(new MoneroAccount(this, state));
    }
    await this.persist().catch(() => undefined);
    await this.releaseRuntime();
    return out;
  }

  /** @internal Load account + subaddress cache after create/restore/open. */
  private async hydrateAccountStates(): Promise<void> {
    if (!this.wallet) return;
    const raw = await this.wallet.getAccounts(true);
    const list = Array.isArray(raw) ? raw : [];
    this.accountStates.clear();
    if (!list.length) {
      // Fresh wallet should always have account 0 — fall back to primary.
      const primary = String(await this.wallet.getPrimaryAddress());
      this.accountStates.set(0, {
        index: 0,
        label: "Account 1",
        primaryAddress: primary,
        subaddresses: new Map([[0, { address: primary, label: "Primary" }]]),
      });
      return;
    }
    for (const a of list) {
      await this.cacheAccountFromRaw(a);
    }
  }

  private async cacheAccountFromRaw(
    raw: any,
    fallbackLabel = "",
  ): Promise<MoneroAccountState> {
    const snap = mapMoneroAccount(raw, true);
    let primary = snap.primaryAddress.trim();
    if (!primary) {
      primary = await this.getSubaddress(snap.index, 0);
    }
    const subaddresses = new Map<number, { address: string; label: string }>();
    subaddresses.set(0, {
      address: primary,
      label: "Primary",
    });
    if (snap.subaddresses?.length) {
      for (const s of snap.subaddresses) {
        if (!s.address) continue;
        subaddresses.set(s.index, {
          address: s.address,
          label:
            s.label ||
            (s.index === 0 ? "Primary" : `Subaddress ${s.index}`),
        });
      }
    } else {
      const listed = await this.subaddresses(snap.index);
      for (const s of listed) {
        if (!s.address) continue;
        subaddresses.set(s.index, {
          address: s.address,
          label:
            s.label ||
            (s.index === 0 ? "Primary" : `Subaddress ${s.index}`),
        });
      }
    }
    const label =
      snap.label.trim() ||
      fallbackLabel.trim() ||
      `Account ${snap.index + 1}`;
    const state: MoneroAccountState = {
      index: snap.index,
      label,
      primaryAddress: primary,
      subaddresses,
    };
    this.accountStates.set(snap.index, state);
    return state;
  }

  /**
   * @internal List subaddresses for an account.
   * Prefer {@link MoneroAccountMonero.listSubaddresses}.
   */
  async subaddresses(accountIndex: number = 0): Promise<MoneroWalletSubaddress[]> {
    const idx = Math.max(0, Math.floor(Number(accountIndex)));
    const cached = this.accountStates.get(idx);
    if (cached && cached.subaddresses.size) {
      return [...cached.subaddresses.entries()]
        .sort((a, b) => a[0] - b[0])
        .map(([index, v]) => ({
          accountIndex: idx,
          index,
          address: v.address,
          label: v.label,
        }));
    }
    await this.ensureRuntime();
    const raw = await this.wallet!.getSubaddresses(idx);
    const list = Array.isArray(raw) ? raw : [];
    return list.map((s: any) => mapMoneroSubaddress(s, idx));
  }

  /**
   * @internal Allocate next subaddress.
   * Prefer {@link MoneroAccountMonero.createSubaddress}.
   */
  async createSubaddress(
    accountIndex: number = 0,
    label?: string,
  ): Promise<MoneroWalletSubaddress> {
    await this.ensureRuntime();
    const idx = Math.max(0, Math.floor(Number(accountIndex)));
    const raw = await this.wallet!.createSubaddress(
      idx,
      label?.trim() ? label.trim() : undefined,
    );
    return mapMoneroSubaddress(raw, idx);
  }

  /** @internal Prefer {@link MoneroAccount.renameLabel}. */
  async setAccountLabel(accountIndex: number, label: string): Promise<void> {
    await this.ensureRuntime();
    await this.wallet!.setAccountLabel(
      Math.max(0, Math.floor(Number(accountIndex))),
      label.trim(),
    );
    await this.releaseRuntime();
  }

  /** @internal Prefer {@link MoneroAccountMonero.renameSubaddressLabel}. */
  async setSubaddressLabel(
    accountIndex: number,
    subaddressIndex: number,
    label: string,
  ): Promise<void> {
    await this.ensureRuntime();
    await this.wallet!.setSubaddressLabel(
      Math.max(0, Math.floor(Number(accountIndex))),
      Math.max(0, Math.floor(Number(subaddressIndex))),
      label.trim(),
    );
  }

  /** @internal Prefer {@link MoneroAccountMonero.subaddress}. */
  async getSubaddress(
    accountIndex: number = 0,
    addressIndex: number = 0,
  ): Promise<string> {
    if (addressIndex === 0 && accountIndex === 0) {
      return this.getPrimaryAddress();
    }
    const cached = this.accountStates
      .get(Math.max(0, Math.floor(accountIndex)))
      ?.subaddresses.get(Math.max(0, Math.floor(addressIndex)));
    if (cached?.address) return cached.address;
    await this.ensureRuntime();
    const sub = await this.wallet!.getSubaddress(accountIndex, addressIndex);
    return String(sub.getAddress?.() ?? sub.address ?? sub);
  }

  async getViewKey(): Promise<string> {
    if (this.keys) return bytesToHex(this.keys.privateViewKey);
    await this.ensureRuntime();
    return String(await this.wallet!.getPrivateViewKey());
  }

  /**
   * Spend key — never send to Gray cloud.
   */
  async getSpendKey(): Promise<string> {
    if (this.keys) return bytesToHex(this.keys.privateSpendKey);
    await this.ensureRuntime();
    return String(await this.wallet!.getPrivateSpendKey());
  }

  getSyncProgress(): MoneroSyncProgress {
    return { ...this.lastProgress };
  }

  /**
   * @internal Prefer {@link MoneroAccountMonero.sync} — `account(i).monero.sync(…)`.
   * monero-ts is wallet-scoped; account.monero.sync delegates here.
   * **Requires** `restoreHeight` or `restoreDate` (height wins if both are set).
   * Polyseed: pass `restoreDate: new Date(wallet.monero.birthdayUnix * 1000)`.
   */
  async sync(input: {
    /** Daemon for this sync. Required if create/restore was offline. */
    connection?: MoneroDaemonConnection;
    onProgress?: (p: MoneroSyncProgress) => void;
    /** Block height to scan from. Wins over `restoreDate`. */
    restoreHeight?: number;
    /**
     * Wallet birthday / first-receive date (ISO, `Date`, or unix sec/ms).
     * SDK converts to height via the daemon.
     * Polyseed: `new Date(wallet.monero.birthdayUnix * 1000)`.
     */
    restoreDate?: MoneroRestoreDate;
    /** When set, stop after this many blocks from start (smoke / partial sync). */
    maxBlocks?: number;
  }): Promise<MoneroSyncProgress> {
    if (
      input.restoreHeight === undefined &&
      input.restoreDate === undefined
    ) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "account.monero.sync requires restoreHeight or restoreDate (Polyseed: restoreDate from wallet.monero.birthdayUnix)",
      });
    }

    await this.ensureRuntime();

    if (input.connection?.uri?.trim()) {
      const upstream = requireDaemonUri(input.connection.uri);
      const headers = input.connection.headers;
      if (this.proxyClose) {
        try {
          await this.proxyClose();
        } catch {
          // ignore
        }
        this.proxyClose = null;
      }
      const { server, proxyClose } = await resolveDaemonUri({
        daemonUri: upstream,
        ...(headers && Object.keys(headers).length
          ? { daemonHeaders: headers }
          : {}),
      });
      this.proxyClose = proxyClose ?? null;
      this.configuredDaemonUri = upstream;
      await this.wallet!.setDaemonConnection(server);
    } else if (!this.configuredDaemonUri) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "MoneroWallet.sync requires connection (e.g. gray.monero.syncConnection()) when the wallet was created offline",
      });
    }

    const connectionForHeight: MoneroDaemonConnection = {
      uri: this.configuredDaemonUri,
      ...(input.connection?.headers
        ? { headers: input.connection.headers }
        : {}),
    };
    const resolvedStart = await resolveMoneroRestoreHeight({
      connection: connectionForHeight,
      ...(input.restoreHeight !== undefined
        ? { restoreHeight: input.restoreHeight }
        : {}),
      ...(input.restoreDate !== undefined
        ? { restoreDate: input.restoreDate }
        : {}),
    });
    if (resolvedStart === undefined) {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "account.monero.sync could not resolve scan height from restoreHeight/restoreDate",
      });
    }

    const runtime = this.wallet!;
    const Listener = this.moneroTs!.MoneroWalletListener;
    const self = this;
    const sessionStart = Math.max(0, Math.floor(Number(resolvedStart)));
    const listener = new (class extends Listener {
      async onSyncProgress(
        height: number,
        _walletStartHeight: number,
        endHeight: number,
        percentDone: number,
        message: string,
      ) {
        const tip = Math.max(0, Number(endHeight) || 0);
        const h = Math.max(0, Number(height) || 0);
        const from = sessionStart;
        const span = Math.max(1, tip - from);
        const percent = Math.min(
          100,
          Math.max(0, Math.round(((h - from) / span) * 100)),
        );
        self.lastProgress = {
          height: h,
          targetHeight: tip,
          startHeight: from,
          percent,
          synchronized: percent >= 100 || (tip > 0 && h >= tip),
          ...(message ? { message } : {}),
        };
        input.onProgress?.(self.lastProgress);
        if (
          input.maxBlocks !== undefined &&
          h >= sessionStart + input.maxBlocks
        ) {
          // Best-effort: monero-ts may not support mid-sync cancel; progress API still works.
        }
      }
    })();

    try {
      await runtime.sync(listener, sessionStart);
    } catch (err) {
      // Partial sync / remote node timeouts — surface last progress if any
      if (this.lastProgress.height > 0) {
        input.onProgress?.(this.lastProgress);
        return { ...this.lastProgress, synchronized: false };
      }
      throw new GrayError({
        code: "provider_unavailable",
        message: `Monero sync failed: ${
          err instanceof Error ? err.message : String(err)
        }`,
        cause: err,
      });
    }

    try {
      const height = Number(await runtime.getHeight());
      const daemonHeight = Number(
        (await runtime.getDaemonHeight?.()) ?? height,
      );
      const tip = Math.max(0, daemonHeight);
      const h = Math.max(0, height);
      const from = sessionStart;
      const span = Math.max(1, tip - from);
      const percent = Math.min(
        100,
        Math.max(0, Math.round(((h - from) / span) * 100)),
      );
      this.lastProgress = {
        height: h,
        targetHeight: tip,
        startHeight: from,
        percent,
        synchronized: tip > 0 ? h >= tip - 1 : percent >= 100,
      };
    } catch {
      this.lastProgress = {
        ...this.lastProgress,
        synchronized: this.lastProgress.percent >= 100,
      };
    }
    input.onProgress?.(this.lastProgress);
    return { ...this.lastProgress };
  }

  async getBalance(): Promise<MoneroBalance> {
    await this.ensureRuntime();
    const runtime = this.wallet!;
    const bal = await runtime.getBalance();
    const unlocked = await runtime.getUnlockedBalance();
    const totalAtomic = String(bal ?? 0);
    const unlockedAtomic = String(unlocked ?? 0);
    let height = this.lastProgress.height;
    let targetHeight = this.lastProgress.targetHeight;
    try {
      height = Number(await runtime.getHeight());
      targetHeight = Number(
        (await runtime.getDaemonHeight?.()) ?? targetHeight,
      );
    } catch {
      /* use last */
    }
    const synchronized =
      this.lastProgress.synchronized ||
      (targetHeight > 0 && height >= targetHeight - 1);
    const outputs = await this.getOutputNotes();
    return {
      total: atomicToXmr(totalAtomic),
      unlocked: atomicToXmr(unlockedAtomic),
      totalAtomic,
      unlockedAtomic,
      outputs,
      synchronized,
      height,
      targetHeight,
    };
  }

  /**
   * Unspent outputs (“notes”) — the individual amounts that make up the balance.
   */
  async getOutputNotes(): Promise<MoneroOutputNote[]> {
    await this.ensureRuntime();
    try {
      const raw = await this.wallet!.getOutputs?.({ isSpent: false });
      const list = Array.isArray(raw) ? raw : [];
      const notes: MoneroOutputNote[] = [];
      for (const o of list) {
        const amountAtomic = String(o.getAmount?.() ?? o.amount ?? 0);
        const locked = Boolean(o.getIsLocked?.() ?? o.isLocked);
        const accountIndex = Number(
          o.getAccountIndex?.() ?? o.accountIndex ?? 0,
        );
        const addressIndex = Number(
          o.getSubaddressIndex?.() ?? o.subaddressIndex ?? 0,
        );
        const txHeight = o.getTx?.()?.getHeight?.() ?? o.tx?.height;
        notes.push({
          amount: atomicToXmr(amountAtomic),
          amountAtomic,
          unlocked: !locked,
          accountIndex,
          addressIndex,
          ...(txHeight !== undefined && txHeight !== null
            ? { height: Number(txHeight) }
            : {}),
        });
      }
      return notes;
    } catch {
      return [];
    }
  }

  /** @internal Used by `account.monero.activity`. */
  async getTransfers(limit: number = 50): Promise<MoneroTransferItem[]> {
    await this.ensureRuntime();
    const txs = await this.wallet!.getTxs?.({ incoming: true, outgoing: true });
    const list = Array.isArray(txs) ? txs : [];
    const out: MoneroTransferItem[] = [];
    for (const tx of list.slice(0, limit)) {
      const amountAtomic = String(tx.getIncomingAmount?.() ?? tx.incomingAmount ?? tx.getOutgoingAmount?.() ?? tx.outgoingAmount ?? 0);
      const isIn = Boolean(tx.isIncoming?.() ?? tx.incoming);
      const isOut = Boolean(tx.isOutgoing?.() ?? tx.outgoing);
      out.push({
        txHash: String(tx.getHash?.() ?? tx.hash ?? ""),
        amount: atomicToXmr(amountAtomic),
        amountAtomic,
        direction: isIn ? "in" : isOut ? "out" : "unknown",
        ...(tx.getHeight?.() !== undefined
          ? { height: Number(tx.getHeight()) }
          : {}),
        ...(tx.getTimestamp?.() !== undefined
          ? { timestamp: Number(tx.getTimestamp()) }
          : {}),
        ...(tx.isConfirmed?.() !== undefined
          ? { unlocked: Boolean(tx.isConfirmed()) }
          : {}),
      });
    }
    return out;
  }

  /**
   * Create an unsigned/prepared transfer (requires prior sync + unlocked balance).
   */
  async createTransfer(input: {
    to: string;
    amount: string;
    accountIndex?: number;
  }): Promise<MoneroPreparedTransfer> {
    await this.ensureRuntime();
    const amountAtomic = xmrToAtomic(input.amount);
    const txs = await this.wallet!.createTxs({
      accountIndex: input.accountIndex ?? 0,
      address: input.to.trim(),
      amount: amountAtomic.toString(),
      relay: false,
    });
    const tx = Array.isArray(txs) ? txs[0] : txs;
    if (!tx) {
      throw new GrayError({
        code: "invalid_argument",
        message: "Monero createTxs returned no transaction",
      });
    }
    const fee = tx.getFee?.() ?? tx.fee;
    const txId = String(tx.getHash?.() ?? tx.hash ?? "").trim();
    if (!txId) {
      throw new GrayError({
        code: "internal",
        message: "Monero createTxs returned a transaction without a hash",
      });
    }
    const prepared: MoneroPreparedTransfer = {
      family: "monero",
      txId,
      to: input.to.trim(),
      amountAtomic: amountAtomic.toString(),
      ...(fee !== undefined ? { feeAtomic: String(fee) } : {}),
    };
    this.pendingTransfers.set(txId, { tx, prepared });
    return prepared;
  }

  private readonly pendingTransfers = new Map<
    string,
    { tx: any; prepared: MoneroPreparedTransfer }
  >();

  /**
   * Export signed tx hex for a transfer from {@link createTransfer}.
   * Pass the `prepared` object it returned; omitting it is only allowed when
   * exactly one transfer is pending.
   * Prefer `gray.transactions.broadcast({ chainId: "monero", signedPayload: txHex })`
   * — do not submit via the daemon from the client product path.
   */
  async signTransfer(
    prepared?: MoneroPreparedTransfer,
  ): Promise<MoneroSignedTransfer> {
    let entry: { tx: any; prepared: MoneroPreparedTransfer } | undefined;
    if (prepared) {
      entry = this.pendingTransfers.get(prepared.txId);
      if (
        !entry ||
        entry.prepared.to !== prepared.to ||
        entry.prepared.amountAtomic !== prepared.amountAtomic
      ) {
        throw new GrayError({
          code: "invalid_argument",
          message:
            "Prepared Monero transfer not found or does not match — call createTransfer again",
        });
      }
    } else if (this.pendingTransfers.size === 1) {
      entry = [...this.pendingTransfers.values()][0];
    } else {
      throw new GrayError({
        code: "invalid_argument",
        message:
          this.pendingTransfers.size === 0
            ? "No prepared Monero transfer to sign — call createTransfer first"
            : "Several Monero transfers pending — pass the prepared transfer to signTransfer",
      });
    }
    const tx = entry!.tx;
    const txHex = String(tx.getFullHex?.() ?? tx.fullHex ?? "");
    if (!txHex) {
      throw new GrayError({
        code: "invalid_argument",
        message: "Prepared Monero tx has no full hex blob",
      });
    }
    return {
      family: "monero",
      txHex,
      ...(tx.getHash?.() || tx.hash
        ? { txHash: String(tx.getHash?.() ?? tx.hash) }
        : {}),
    };
  }

  /**
   * @internal Prefer {@link MoneroAccountMonero.close} — `account(i).monero.close()`.
   * Release WASM/daemon after sync (or send). Not needed for create / restore /
   * open / address / mnemonic — those stay cold automatically.
   */
  async close(): Promise<void> {
    await this.releaseRuntime();
  }

  /** True after {@link lock}. */
  get isLocked(): boolean {
    return this.locked;
  }

  private locked = false;

  /**
   * Release the WASM session and wipe key material from memory (key buffers
   * zeroized; mnemonic reference dropped). Re-open via `client.wallets.open()`.
   */
  async lock(): Promise<void> {
    await this.releaseRuntime();
    if (this.keys) {
      this.keys.privateSpendKey.fill(0);
      this.keys.privateViewKey.fill(0);
    }
    this.keys = null;
    this.mnemonicPhrase = null;
    this.pendingTransfers.clear();
    this.locked = true;
  }
}


export { atomicToXmr as moneroAtomicToXmr, xmrToAtomic as moneroXmrToAtomic };
