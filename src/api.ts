export { GrayKeystore } from "./keystore.js";
export { KeystoreDb, MASTER_KEY_SLOT, VERIFIER_SLOT } from "./db.js";
export type { KeystoreStore } from "./store.js";
export { SqliteKeystoreStore } from "./sqlite/store.js";
/** Node SQLite types — file open lives in `@gray3/keystore/node` / `sqlite: { path }`. */
export type { SqliteDriver, SqliteStatement } from "./sqlite/schema.js";
export { memoryAdapter } from "./adapters/memory.js";
export { localStorageAdapter } from "./adapters/local-storage.js";
export { asyncKvAdapter } from "./adapters/async-kv.js";
export {
  sealSecret,
  openSecret,
  deriveKeyFromPassword,
  assertScryptParams,
  randomKey,
  toHex,
  fromHex,
  SCRYPT_N,
  SCRYPT_R,
  SCRYPT_P,
} from "./crypto.js";
export type { EnvelopeContext, ScryptParams, SealMode } from "./crypto.js";
export type {
  KeystoreAdapter,
  KeystoreCreateOptions,
  SqliteOpenOptions,
  WebSqliteOptions,
  ExpoSqliteHandle,
  StoredWalletMeta,
  StoredAccountMeta,
  StoredSlotMeta,
  WalletKind,
  SecretEnvelope,
  WalletSecret,
  MnemonicSecret,
  PrivateKeySecret,
  NativeMoneroSecret,
} from "./types.js";
export { GrayError, isGrayError } from "@gray3/core";
export type { GrayChainId } from "@gray3/core";
