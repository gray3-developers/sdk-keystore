import { GrayError } from "@gray3/core";
import type { KeystoreStore } from "./store.js";
import type {
  KeystoreAdapter,
  SecretEnvelope,
  StoredAccountMeta,
  StoredSlotMeta,
  StoredWalletMeta,
} from "./types.js";

const WALLETS_KEY = "wallets";
const accountsKey = (walletId: string) => `accounts:${walletId}`;
const slotsKey = (walletId: string) => `slots:${walletId}`;
const secretKey = (walletId: string) => `secret:${walletId}`;
const settingKey = (key: string) => `setting:${key}`;
export const MASTER_KEY_SLOT = "__master_key_v1";
export const VERIFIER_SLOT = "__verifier_v2";

/**
 * KV-backed store (localStorage / AsyncStorage / memory).
 * Fine for small installs; prefer SQLite at 100 wallets × 100 accounts.
 *
 * The wallet list is a single JSON value, so read-modify-write updates are
 * serialized through an in-process mutex. Two processes sharing one KV
 * backend are not coordinated.
 */
export class KeystoreDb implements KeystoreStore {
  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly adapter: KeystoreAdapter,
    private readonly prefix: string,
  ) {}

  private k(key: string): string {
    return `${this.prefix}/${key}`;
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => undefined);
    return run;
  }

  async listWallets(): Promise<StoredWalletMeta[]> {
    const raw = await this.adapter.getItem(this.k(WALLETS_KEY));
    if (!raw) return [];
    return JSON.parse(raw) as StoredWalletMeta[];
  }

  async getWallet(id: string): Promise<StoredWalletMeta | null> {
    const all = await this.listWallets();
    return all.find((w) => w.id === id) ?? null;
  }

  upsertWallet(meta: StoredWalletMeta): Promise<void> {
    return this.exclusive(async () => {
      const all = await this.listWallets();
      const i = all.findIndex((w) => w.id === meta.id);
      if (i >= 0) all[i] = meta;
      else all.push(meta);
      await this.adapter.setItem(this.k(WALLETS_KEY), JSON.stringify(all));
    });
  }

  deleteWallet(id: string): Promise<void> {
    return this.exclusive(() => this.deleteWalletUnlocked(id));
  }

  private async deleteWalletUnlocked(id: string): Promise<void> {
    const all = (await this.listWallets()).filter((w) => w.id !== id);
    await this.adapter.setItem(this.k(WALLETS_KEY), JSON.stringify(all));
    await this.adapter.removeItem(this.k(accountsKey(id)));
    await this.adapter.removeItem(this.k(slotsKey(id)));
    await this.adapter.removeItem(this.k(secretKey(id)));
  }

  async listAccounts(walletId: string): Promise<StoredAccountMeta[]> {
    const raw = await this.adapter.getItem(this.k(accountsKey(walletId)));
    if (!raw) return [];
    return JSON.parse(raw) as StoredAccountMeta[];
  }

  async replaceAccounts(
    walletId: string,
    accounts: StoredAccountMeta[],
  ): Promise<void> {
    await this.adapter.setItem(
      this.k(accountsKey(walletId)),
      JSON.stringify(accounts),
    );
  }

  async listSlots(walletId: string): Promise<StoredSlotMeta[]> {
    const raw = await this.adapter.getItem(this.k(slotsKey(walletId)));
    if (!raw) return [];
    return JSON.parse(raw) as StoredSlotMeta[];
  }

  async replaceSlots(walletId: string, slots: StoredSlotMeta[]): Promise<void> {
    await this.adapter.setItem(
      this.k(slotsKey(walletId)),
      JSON.stringify(slots),
    );
  }

  async getSecret(walletId: string): Promise<SecretEnvelope | null> {
    const raw = await this.adapter.getItem(this.k(secretKey(walletId)));
    if (!raw) return null;
    return JSON.parse(raw) as SecretEnvelope;
  }

  async setSecret(walletId: string, envelope: SecretEnvelope): Promise<void> {
    await this.adapter.setItem(
      this.k(secretKey(walletId)),
      JSON.stringify(envelope),
    );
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

  clearAll(): Promise<void> {
    return this.exclusive(async () => {
      const all = await this.listWallets();
      for (const w of all) {
        await this.deleteWalletUnlocked(w.id);
      }
      await this.adapter.setItem(this.k(WALLETS_KEY), JSON.stringify([]));
      if (this.adapter.getAllKeys) {
        const keys = await this.adapter.getAllKeys();
        const prefix = `${this.prefix}/`;
        for (const key of keys) {
          if (key.startsWith(prefix)) {
            await this.adapter.removeItem(key);
          }
        }
      } else {
        await this.adapter.removeItem(this.k(settingKey(MASTER_KEY_SLOT)));
        await this.adapter.removeItem(this.k(settingKey(VERIFIER_SLOT)));
      }
    });
  }

  async getSetting(key: string): Promise<string | null> {
    return this.adapter.getItem(this.k(settingKey(key)));
  }

  async setSetting(key: string, value: string): Promise<void> {
    await this.adapter.setItem(this.k(settingKey(key)), value);
  }

  async removeSetting(key: string): Promise<void> {
    await this.adapter.removeItem(this.k(settingKey(key)));
  }
}
