import type { ChainFamily, GrayChainId } from "@gray3/core";
import type {
  AddressTypeEntry,
  GrayStoredMoneroState,
  GrayStoredSubaddress,
} from "@gray3/client";
import type { SqliteDriver } from "./sqlite/schema.js";
import type { ExpoSqliteDatabase } from "./sqlite/expo.js";

/** Pluggable KV — works with localStorage, AsyncStorage, SQLite wrappers, etc. */
export type KeystoreAdapter = {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
  /** Optional; used for wipe / migration. */
  getAllKeys?(): Promise<string[]>;
};

export type WalletKind =
  | "mnemonic"
  | "private_key"
  | "watch"
  | "native_monero";

/** Public account row — address / path / index only. Keys are never stored here. */
export type StoredAccountMeta = {
  id: string;
  walletId: string;
  chainId: GrayChainId;
  address: string;
  index: number;
  path: string;
  family: ChainFamily;
  label?: string;
  /** Multi-chain HD account slot. */
  slotId?: string;
  /** All receive formats (BTC / Gram / …). */
  allAddresses?: AddressTypeEntry[];
  createdAt: string;
};

/** Public wallet row (no secrets). */
export type StoredWalletMeta = {
  id: string;
  label: string;
  kind: WalletKind;
  enabledChains?: GrayChainId[];
  /**
   * Wallet-level custom paths (create/import only).
   * `evm` for EVM family; per chainId otherwise (`litecoin`, `solana`, …).
   * Bitcoin: `bitcoin` / `bitcoin_native` / `bitcoin_nested` /
   * `bitcoin_legacy` / `bitcoin_taproot`.
   */
  paths?: Partial<{ evm: string } & Record<string, string>>;
  createdAt: string;
  updatedAt: string;
};

export type StoredSlotMeta = {
  id: string;
  walletId: string;
  index: number;
  label?: string;
  /** Cached Monero balance + activity (device-local UI state). */
  monero?: GrayStoredMoneroState;
  /** Allocated Monero subaddresses (index 1+). */
  subaddresses?: GrayStoredSubaddress[];
  createdAt: string;
};

/**
 * Sealed secret. The AEAD associated data is
 * `gray-keystore:v2:<walletId>:<kind>`, binding the ciphertext to its wallet.
 */
export type SecretEnvelope = {
  v: 2;
  /** scrypt = password; raw = master key; none = plaintext (encryption: false) */
  kdf: "scrypt" | "raw" | "none";
  salt: string;
  nonce: string;
  /** Ciphertext hex — or plaintext utf8-hex when kdf === "none". */
  ciphertext: string;
  /** scrypt params; always present when kdf === "scrypt". */
  N?: number;
  r?: number;
  p?: number;
};

export type MnemonicSecret = {
  v: 1;
  kind: "mnemonic";
  mnemonic: string;
  bip39Passphrase?: string;
};

export type PrivateKeySecret = {
  v: 1;
  kind: "private_key";
  privateKey: string;
  chainId: GrayChainId;
};

export type NativeMoneroSecret = {
  v: 1;
  kind: "native_monero";
  mnemonic: string;
  seedType: "polyseed" | "legacy";
  birthdayUnix?: number;
};

export type WalletSecret =
  | MnemonicSecret
  | PrivateKeySecret
  | NativeMoneroSecret;

/**
 * How to open SQLite:
 * - `{ path }` — Node (better-sqlite3 inside SDK)
 * - `{ expo }` — Expo (`SQLite.openDatabaseSync(...)` handle; wrapped inside SDK)
 * - `{ web }` — Browser / Chrome extension (sql.js + IndexedDB inside SDK)
 * - `{ driver }` — custom advanced driver
 */
export type SqliteOpenOptions =
  | { path: string }
  | { expo: ExpoSqliteHandle }
  | { web: WebSqliteOptions }
  | { driver: SqliteDriver };

/** Duck-typed expo-sqlite sync DB (avoid depending on `expo-sqlite` in types). */
export type ExpoSqliteHandle = ExpoSqliteDatabase;

/**
 * Browser / extension SQLite (sql.js + IndexedDB). The sql.js WASM binary is
 * never fetched from a CDN — host it with your app and pass `wasmUrl`
 * (URL of `sql-wasm.wasm`) or a `locateFile` resolver.
 */
export type WebSqliteOptions = {
  /** IndexedDB record name for this database. */
  name: string;
  wasmUrl?: string;
  locateFile?: (file: string) => string;
};

export type KeystoreCreateOptions = {
  /**
   * Low-level KV backend. Prefer `sqlite: { driver }` for production scale.
   * Pass **either** `adapter` **or** `sqlite` (not both).
   */
  adapter?: KeystoreAdapter;
  /**
   * SQLite store — recommended for large wallet lists (rows are indexed;
   * KV mode rewrites the whole wallet list on every change).
   * Meta as SQL rows; mnemonic / privateKey / Monero seed sealed when encryption on.
   * - `{ path }` → Node (better-sqlite3 inside the SDK)
   * - `{ expo }` → Expo (`openDatabaseSync` handle — driver wrap inside SDK)
   * - `{ web }` → Browser / extension (sql.js + IndexedDB; requires `wasmUrl` or `locateFile`)
   * - `{ driver }` → custom advanced driver
   */
  sqlite?: SqliteOpenOptions;
  /**
   * Encrypt mnemonic / private keys / Monero seed. @default true
   * Always pass `password` or `encryptionKey` in production.
   */
  encryption?: boolean;
  /**
   * User password / PIN — required when `encryption` is true (unless `encryptionKey`).
   * App does **not** call unlock — pass the same PIN to GrayClient wallet ops.
   */
  password?: string;
  /**
   * Raw 32-byte encryption key (you manage it).
   * Mutually exclusive with password. Only when `encryption` is true.
   */
  encryptionKey?: Uint8Array;
  /**
   * Where to persist an auto-generated master key when encryption is on and
   * neither password nor encryptionKey is set. Pass a Keychain / SecureStore
   * (or other OS-protected) adapter here.
   */
  masterKeyAdapter?: KeystoreAdapter;
  /**
   * Allow the auto-generated master key to be stored in plaintext in the
   * same KV adapter / SQLite database as the sealed secrets. This protects
   * nothing against anyone who can read the store — development only.
   * @default false
   */
  insecure?: boolean;
  /** Namespace prefix for KV keys (default: "gray-keystore"). Ignored for sqlite rows. */
  prefix?: string;
};

