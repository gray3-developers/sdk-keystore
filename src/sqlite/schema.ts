/**
 * Minimal sync SQLite driver — Node path uses better-sqlite3 internally;
 * Expo / web pass expo-sqlite or wa-sqlite via `sqlite: { driver }`.
 */
export type SqliteStatement = {
  run(...params: unknown[]): unknown;
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
};

export type SqliteDriver = {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  /** Optional transaction helper. */
  transaction?<T>(fn: () => T): T;
};

export const SQLITE_SCHEMA = `
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS wallets (
  id TEXT PRIMARY KEY NOT NULL,
  label TEXT NOT NULL,
  kind TEXT NOT NULL,
  paths_json TEXT,
  enabled_chains_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS slots (
  id TEXT PRIMARY KEY NOT NULL,
  wallet_id TEXT NOT NULL,
  idx INTEGER NOT NULL,
  label TEXT,
  monero_json TEXT,
  subaddresses_json TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (wallet_id) REFERENCES wallets(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_slots_wallet ON slots(wallet_id);

CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY NOT NULL,
  wallet_id TEXT NOT NULL,
  chain_id TEXT NOT NULL,
  address TEXT NOT NULL,
  idx INTEGER NOT NULL,
  path TEXT NOT NULL,
  family TEXT NOT NULL,
  label TEXT,
  slot_id TEXT,
  all_addresses_json TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (wallet_id) REFERENCES wallets(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_accounts_wallet ON accounts(wallet_id);
CREATE INDEX IF NOT EXISTS idx_accounts_wallet_chain ON accounts(wallet_id, chain_id);

-- Encrypted envelopes only (mnemonic / private key ciphertext)
CREATE TABLE IF NOT EXISTS secrets (
  wallet_id TEXT PRIMARY KEY NOT NULL,
  envelope_json TEXT NOT NULL,
  FOREIGN KEY (wallet_id) REFERENCES wallets(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY NOT NULL,
  value TEXT NOT NULL
);
`;
