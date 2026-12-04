import type {
  GrayStoredMoneroState,
  GrayStoredSubaddress,
} from "@gray3/client";
import type { KeystoreStore } from "../store.js";
import type {
  SecretEnvelope,
  StoredAccountMeta,
  StoredSlotMeta,
  StoredWalletMeta,
  WalletKind,
} from "../types.js";
import { SQLITE_SCHEMA, type SqliteDriver } from "./schema.js";
import type { AddressTypeEntry } from "@gray3/client";
import { GrayError, type ChainFamily, type GrayChainId } from "@gray3/core";

type WalletRow = {
  id: string;
  label: string;
  kind: string;
  paths_json: string | null;
  enabled_chains_json: string | null;
  created_at: string;
  updated_at: string;
};

type SlotRow = {
  id: string;
  wallet_id: string;
  idx: number;
  label: string | null;
  monero_json: string | null;
  subaddresses_json: string | null;
  created_at: string;
};

type AccountRow = {
  id: string;
  wallet_id: string;
  chain_id: string;
  address: string;
  idx: number;
  path: string;
  family: string;
  label: string | null;
  slot_id: string | null;
  all_addresses_json: string | null;
  created_at: string;
};

/**
 * SQLite-backed store.
 * - wallets / slots / accounts → plaintext rows (fast at scale)
 * - secrets → encrypted envelope JSON only
 */
export class SqliteKeystoreStore implements KeystoreStore {
  private closed = false;

  constructor(
    private readonly db: SqliteDriver,
    private readonly hooks: {
      flush?: () => Promise<void>;
      close?: () => Promise<void> | void;
    } = {},
  ) {
    this.db.exec(SQLITE_SCHEMA);
    // Migrate older DBs created before monero_json / all_addresses_json existed.
    try {
      this.db.exec(`ALTER TABLE slots ADD COLUMN monero_json TEXT`);
    } catch {
      /* column already present */
    }
    try {
      this.db.exec(`ALTER TABLE slots ADD COLUMN subaddresses_json TEXT`);
    } catch {
      /* column already present */
    }
    try {
      this.db.exec(`ALTER TABLE accounts ADD COLUMN all_addresses_json TEXT`);
    } catch {
      /* column already present */
    }
  }

  async listWallets(): Promise<StoredWalletMeta[]> {
    const rows = this.db
      .prepare(
        `SELECT id, label, kind, paths_json, enabled_chains_json, created_at, updated_at
         FROM wallets ORDER BY created_at ASC`,
      )
      .all() as WalletRow[];
    return rows.map(rowToWallet);
  }

  async getWallet(id: string): Promise<StoredWalletMeta | null> {
    const row = this.db
      .prepare(
        `SELECT id, label, kind, paths_json, enabled_chains_json, created_at, updated_at
         FROM wallets WHERE id = ?`,
      )
      .get(id) as WalletRow | undefined;
    return row ? rowToWallet(row) : null;
  }

  async upsertWallet(meta: StoredWalletMeta): Promise<void> {
    this.db
      .prepare(
        `INSERT INTO wallets (id, label, kind, paths_json, enabled_chains_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           label = excluded.label,
           kind = excluded.kind,
           paths_json = excluded.paths_json,
           enabled_chains_json = excluded.enabled_chains_json,
           updated_at = excluded.updated_at`,
      )
      .run(
        meta.id,
        meta.label,
        meta.kind,
        meta.paths ? JSON.stringify(meta.paths) : null,
        meta.enabledChains ? JSON.stringify(meta.enabledChains) : null,
        meta.createdAt,
        meta.updatedAt,
      );
  }

  async deleteWallet(id: string): Promise<void> {
    const run = () => {
      this.db.prepare(`DELETE FROM secrets WHERE wallet_id = ?`).run(id);
      this.db.prepare(`DELETE FROM accounts WHERE wallet_id = ?`).run(id);
      this.db.prepare(`DELETE FROM slots WHERE wallet_id = ?`).run(id);
      this.db.prepare(`DELETE FROM wallets WHERE id = ?`).run(id);
    };
    if (this.db.transaction) this.db.transaction(run);
    else run();
  }

  async listAccounts(walletId: string): Promise<StoredAccountMeta[]> {
    const rows = this.db
      .prepare(
        `SELECT id, wallet_id, chain_id, address, idx, path, family, label, slot_id, all_addresses_json, created_at
         FROM accounts WHERE wallet_id = ? ORDER BY idx ASC, chain_id ASC`,
      )
      .all(walletId) as AccountRow[];
    return rows.map(rowToAccount);
  }

  async replaceAccounts(
    walletId: string,
    accounts: StoredAccountMeta[],
  ): Promise<void> {
    const run = () => {
      this.db.prepare(`DELETE FROM accounts WHERE wallet_id = ?`).run(walletId);
      const insert = this.db.prepare(
        `INSERT INTO accounts
         (id, wallet_id, chain_id, address, idx, path, family, label, slot_id, all_addresses_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const a of accounts) {
        insert.run(
          a.id,
          walletId,
          a.chainId,
          a.address,
          a.index,
          a.path,
          a.family,
          a.label ?? null,
          a.slotId ?? null,
          a.allAddresses?.length ? JSON.stringify(a.allAddresses) : null,
          a.createdAt,
        );
      }
    };
    if (this.db.transaction) this.db.transaction(run);
    else run();
  }

  async listSlots(walletId: string): Promise<StoredSlotMeta[]> {
    const rows = this.db
      .prepare(
        `SELECT id, wallet_id, idx, label, monero_json, subaddresses_json, created_at
         FROM slots WHERE wallet_id = ? ORDER BY idx ASC`,
      )
      .all(walletId) as SlotRow[];
    return rows.map(rowToSlot);
  }

  async replaceSlots(walletId: string, slots: StoredSlotMeta[]): Promise<void> {
    const run = () => {
      this.db.prepare(`DELETE FROM slots WHERE wallet_id = ?`).run(walletId);
      const insert = this.db.prepare(
        `INSERT INTO slots (id, wallet_id, idx, label, monero_json, subaddresses_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const s of slots) {
        insert.run(
          s.id,
          walletId,
          s.index,
          s.label ?? null,
          s.monero ? JSON.stringify(s.monero) : null,
          s.subaddresses?.length ? JSON.stringify(s.subaddresses) : null,
          s.createdAt,
        );
      }
    };
    if (this.db.transaction) this.db.transaction(run);
    else run();
  }

  async getSecret(walletId: string): Promise<SecretEnvelope | null> {
    const row = this.db
      .prepare(`SELECT envelope_json FROM secrets WHERE wallet_id = ?`)
      .get(walletId) as { envelope_json: string } | undefined;
    if (!row) return null;
    return JSON.parse(row.envelope_json) as SecretEnvelope;
  }

  async setSecret(walletId: string, envelope: SecretEnvelope): Promise<void> {
    this.db
      .prepare(
        `INSERT INTO secrets (wallet_id, envelope_json) VALUES (?, ?)
         ON CONFLICT(wallet_id) DO UPDATE SET envelope_json = excluded.envelope_json`,
      )
      .run(walletId, JSON.stringify(envelope));
  }

  async requireSecret(walletId: string): Promise<SecretEnvelope> {
    const secret = await this.getSecret(walletId);
    if (!secret) {
      throw new GrayError({
        code: "not_found",
        message: `No encrypted secret for wallet ${walletId}`,
      });
    }
    return secret;
  }

  async clearAll(): Promise<void> {
    const run = () => {
      this.db.exec(`DELETE FROM secrets`);
      this.db.exec(`DELETE FROM accounts`);
      this.db.exec(`DELETE FROM slots`);
      this.db.exec(`DELETE FROM wallets`);
      this.db.exec(`DELETE FROM settings`);
    };
    if (this.db.transaction) this.db.transaction(run);
    else run();
  }

  async getSetting(key: string): Promise<string | null> {
    const row = this.db
      .prepare(`SELECT value FROM settings WHERE key = ?`)
      .get(key) as { value: string } | undefined;
    return row?.value ?? null;
  }

  async setSetting(key: string, value: string): Promise<void> {
    this.db
      .prepare(
        `INSERT INTO settings (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      )
      .run(key, value);
  }

  async removeSetting(key: string): Promise<void> {
    this.db.prepare(`DELETE FROM settings WHERE key = ?`).run(key);
  }

  async flush(): Promise<void> {
    if (this.closed) return;
    await this.hooks.flush?.();
  }

  async close(): Promise<void> {
    if (this.closed) return;
    await this.hooks.flush?.();
    this.closed = true;
    await this.hooks.close?.();
  }
}

function rowToWallet(row: WalletRow): StoredWalletMeta {
  const meta: StoredWalletMeta = {
    id: row.id,
    label: row.label,
    kind: row.kind as WalletKind,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
  if (row.paths_json) {
    meta.paths = JSON.parse(row.paths_json) as NonNullable<
      StoredWalletMeta["paths"]
    >;
  }
  if (row.enabled_chains_json) {
    meta.enabledChains = JSON.parse(row.enabled_chains_json) as GrayChainId[];
  }
  return meta;
}

function rowToSlot(row: SlotRow): StoredSlotMeta {
  const slot: StoredSlotMeta = {
    id: row.id,
    walletId: row.wallet_id,
    index: row.idx,
    createdAt: row.created_at,
  };
  if (row.label != null) slot.label = row.label;
  if (row.monero_json) {
    try {
      slot.monero = JSON.parse(row.monero_json) as GrayStoredMoneroState;
    } catch {
      /* ignore corrupt cache */
    }
  }
  if (row.subaddresses_json) {
    try {
      slot.subaddresses = JSON.parse(
        row.subaddresses_json,
      ) as GrayStoredSubaddress[];
    } catch {
      /* ignore corrupt cache */
    }
  }
  return slot;
}

function rowToAccount(row: AccountRow): StoredAccountMeta {
  const account: StoredAccountMeta = {
    id: row.id,
    walletId: row.wallet_id,
    chainId: row.chain_id as GrayChainId,
    address: row.address,
    index: row.idx,
    path: row.path,
    family: row.family as ChainFamily,
    createdAt: row.created_at,
  };
  if (row.label != null) account.label = row.label;
  if (row.slot_id != null) account.slotId = row.slot_id;
  if (row.all_addresses_json) {
    try {
      account.allAddresses = JSON.parse(
        row.all_addresses_json,
      ) as AddressTypeEntry[];
    } catch {
      /* ignore corrupt */
    }
  }
  return account;
}
