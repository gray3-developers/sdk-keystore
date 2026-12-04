import { GrayError, type GrayChainId } from "@gray3/core";
import type {
  GrayStorage,
  GrayStoredAccount,
  GrayStoredChain,
  GrayWalletMeta,
  GrayWalletSecret,
  GrayWalletSnapshot,
} from "@gray3/client";
import { KeystoreDb, MASTER_KEY_SLOT, VERIFIER_SLOT } from "./db.js";
import {
  PasswordKeyring,
  fromHex,
  openSecret,
  randomKey,
  sealSecret,
  timingSafeEqual,
  timingSafeEqualStrings,
  toHex,
  type EnvelopeContext,
  type SealMode,
} from "./crypto.js";
import type { KeystoreStore } from "./store.js";
import { SqliteKeystoreStore } from "./sqlite/store.js";
import { sqliteOpener } from "./openers.js";
import type {
  KeystoreAdapter,
  KeystoreCreateOptions,
  SecretEnvelope,
  StoredAccountMeta,
  StoredSlotMeta,
  StoredWalletMeta,
  WalletSecret,
} from "./types.js";

type CryptoMode =
  | { mode: "keyring"; keyring: PasswordKeyring }
  | { mode: "raw"; key: Uint8Array }
  | { mode: "none" };

/**
 * - `password` — scrypt-derived keys from the user's PIN
 * - `key` — caller-held 32-byte `encryptionKey`
 * - `master` — auto-generated key persisted in `masterKeyAdapter`
 * - `none` — `encryption: false`
 */
type AuthMode = "password" | "key" | "master" | "none";

const VERIFIER_PLAINTEXT = "gray-keystore-verifier";
const VERIFIER_CONTEXT: EnvelopeContext = { walletId: "", kind: "verifier" };

function unauthorized(message: string): GrayError {
  return new GrayError({ code: "unauthorized", message });
}

/**
 * Wallet storage — init once, pass to `GrayClient.create({ storage })`.
 *
 * Production: `sqlite: { path }` (Node), `{ expo }` (Expo), `{ web }` (browser /
 * extension). Secrets sealed when encryption is on — always pass `password`
 * or `encryptionKey`.
 *
 * App should **not** call unlock/lock — GrayClient does that with `password` on
 * create / import / open / reset when encryption is on. Keystores created with
 * `encryptionKey` must be re-opened with {@link unlockWithKey} after `lock()`.
 */
export class GrayKeystore implements GrayStorage {
  private locked = true;
  private crypto: CryptoMode | null = null;

  private constructor(
    private readonly db: KeystoreStore,
    private readonly authMode: AuthMode,
    private readonly masterKeyAdapter: KeystoreAdapter | null,
    private readonly prefix: string,
    /** `encryptionKey` from create(), consumed by the first unlock. */
    private sessionRawKey: Uint8Array | null,
  ) {}

  /**
   * Init keystore (cold start — locked when encryption is on).
   * Pass the instance to GrayClient; do not call unlock yourself.
   */
  static async create(options: KeystoreCreateOptions): Promise<GrayKeystore> {
    const prefix = options.prefix?.trim() || "gray-keystore";
    const hasAdapter = Boolean(options.adapter);
    const hasSqlite = Boolean(options.sqlite);
    const encryption = options.encryption !== false;

    if (hasAdapter === hasSqlite) {
      throw new GrayError({
        code: "invalid_argument",
        message: "Pass either adapter (KV) or sqlite — not both, not neither",
      });
    }
    if (options.password && options.encryptionKey) {
      throw new GrayError({
        code: "invalid_argument",
        message: "Pass either password or encryptionKey, not both",
      });
    }
    if (!encryption && options.encryptionKey) {
      throw new GrayError({
        code: "invalid_argument",
        message: "encryptionKey is not used when encryption: false",
      });
    }

    let authMode: AuthMode;
    let sessionRawKey: Uint8Array | null = null;
    if (!encryption) {
      authMode = "none";
    } else if (options.password !== undefined) {
      if (!options.password) {
        throw new GrayError({
          code: "invalid_argument",
          message: "password must be non-empty when provided",
        });
      }
      authMode = "password";
    } else if (options.encryptionKey) {
      if (options.encryptionKey.length !== 32) {
        throw new GrayError({
          code: "invalid_argument",
          message: "encryptionKey must be 32 bytes",
        });
      }
      authMode = "key";
      sessionRawKey = new Uint8Array(options.encryptionKey);
    } else {
      const separate =
        options.masterKeyAdapter !== undefined &&
        options.masterKeyAdapter !== options.adapter;
      if (!separate && options.insecure !== true) {
        throw new GrayError({
          code: "invalid_argument",
          message:
            "No password, encryptionKey or separate masterKeyAdapter — the master key would sit in plaintext next to the sealed secrets. " +
            "Pass one of those, or insecure: true for development.",
        });
      }
      authMode = "master";
    }

    let db: KeystoreStore;
    if (options.sqlite) {
      if ("path" in options.sqlite) {
        db = await sqliteOpener("path")(options.sqlite.path);
      } else if ("expo" in options.sqlite) {
        db = await sqliteOpener("expo")(options.sqlite.expo);
      } else if ("web" in options.sqlite) {
        db = await sqliteOpener("web")(options.sqlite.web);
      } else {
        db = new SqliteKeystoreStore(options.sqlite.driver);
      }
    } else {
      db = new KeystoreDb(options.adapter!, prefix);
    }

    if (authMode === "none") {
      // Plaintext secrets — always unlocked; password ignored
      const ks = new GrayKeystore(db, "none", null, prefix, null);
      ks.crypto = { mode: "none" };
      ks.locked = false;
      return ks;
    }

    const masterKeyAdapter =
      authMode === "master"
        ? (options.masterKeyAdapter ?? options.adapter ?? null)
        : null;

    // Always start locked when encryption is on (cold start).
    return new GrayKeystore(db, authMode, masterKeyAdapter, prefix, sessionRawKey);
  }

  get isLocked(): boolean {
    return this.locked;
  }

  /** Whether secrets are encrypted (`encryption !== false` at create). */
  get encryptionEnabled(): boolean {
    return this.authMode !== "none";
  }

  /** Lock secrets — zeroizes cached keys. Meta list still works. */
  lock(): void {
    if (this.authMode === "none") return;
    if (this.crypto?.mode === "keyring") this.crypto.keyring.clear();
    if (this.crypto?.mode === "raw") this.crypto.key.fill(0);
    if (this.sessionRawKey) {
      this.sessionRawKey.fill(0);
      this.sessionRawKey = null;
    }
    this.crypto = null;
    this.locked = true;
  }

  /**
   * Unlock secrets for this session (called by GrayClient — not the app).
   *
   * - Password mode: the PIN is checked against the stored verifier. When
   *   already unlocked, the PIN is still compared (constant time) with the
   *   session PIN and a mismatch throws `unauthorized`.
   * - encryptionKey mode: the first unlock uses the key passed to `create()`;
   *   after `lock()` use {@link unlockWithKey}.
   * - Master-key mode: reloads the master key.
   * - Plaintext mode (`encryption: false`): no-op.
   */
  async unlock(password?: string): Promise<void> {
    if (this.authMode === "none") {
      this.crypto = { mode: "none" };
      this.locked = false;
      return;
    }

    if (this.authMode === "password") {
      if (!password) {
        throw new GrayError({
          code: "invalid_argument",
          message: "password required to unlock",
        });
      }
      if (!this.locked && this.crypto?.mode === "keyring") {
        if (!timingSafeEqualStrings(this.crypto.keyring.password, password)) {
          throw unauthorized("wrong password");
        }
        return;
      }
      const keyring = new PasswordKeyring(password);
      try {
        await this.verifyCredentials({ mode: "keyring", keyring }, "wrong password");
      } catch (err) {
        keyring.clear();
        throw err;
      }
      this.crypto = { mode: "keyring", keyring };
      this.locked = false;
      return;
    }

    if (!this.locked && this.crypto) return;

    if (this.authMode === "key") {
      if (!this.sessionRawKey) {
        throw unauthorized(
          "Keystore is locked — call unlockWithKey(encryptionKey) to re-open it",
        );
      }
      const key = this.sessionRawKey;
      this.sessionRawKey = null;
      await this.openWithKey(key);
      return;
    }

    const key = await loadOrCreateMasterKey({
      adapter: this.masterKeyAdapter,
      store: this.db,
      prefix: this.prefix,
      hasSealedData: () => this.hasSealedData(),
    });
    await this.openWithKey(key);
  }

  /**
   * Re-open an `encryptionKey` keystore. When already unlocked, the key is
   * compared (constant time) with the session key.
   */
  async unlockWithKey(encryptionKey: Uint8Array): Promise<void> {
    if (this.authMode !== "key") {
      throw new GrayError({
        code: "invalid_argument",
        message: "unlockWithKey is only for keystores created with encryptionKey",
      });
    }
    if (!(encryptionKey instanceof Uint8Array) || encryptionKey.length !== 32) {
      throw new GrayError({
        code: "invalid_argument",
        message: "encryptionKey must be 32 bytes",
      });
    }
    if (!this.locked && this.crypto?.mode === "raw") {
      if (!timingSafeEqual(this.crypto.key, encryptionKey)) {
        throw unauthorized("wrong encryption key");
      }
      return;
    }
    if (this.sessionRawKey) {
      this.sessionRawKey.fill(0);
      this.sessionRawKey = null;
    }
    await this.openWithKey(new Uint8Array(encryptionKey));
  }

  /** Flush pending writes, lock, and release the underlying database. */
  async close(): Promise<void> {
    this.lock();
    await this.db.close?.();
  }

  private async openWithKey(key: Uint8Array): Promise<void> {
    const message =
      this.authMode === "key" ? "wrong encryption key" : "master key does not match this keystore";
    try {
      await this.verifyCredentials({ mode: "raw", key }, message);
    } catch (err) {
      key.fill(0);
      throw err;
    }
    this.crypto = { mode: "raw", key };
    this.locked = false;
  }

  /**
   * Check credentials against the stored verifier envelope. Stores without one
   * (e.g. no settings slot) are checked against a sealed wallet secret, then
   * enrolled when possible. An empty store accepts the first credentials.
   */
  private async verifyCredentials(mode: SealMode, wrongMessage: string): Promise<void> {
    const stored = await this.db.getSetting?.(VERIFIER_SLOT);
    if (stored) {
      let envelope: SecretEnvelope;
      try {
        envelope = JSON.parse(stored) as SecretEnvelope;
      } catch {
        throw new GrayError({
          code: "internal",
          message: "Corrupt keystore verifier",
          httpStatus: 500,
        });
      }
      let plain: string;
      try {
        plain = openSecret(envelope, mode, VERIFIER_CONTEXT);
      } catch {
        throw unauthorized(wrongMessage);
      }
      if (plain !== VERIFIER_PLAINTEXT) throw unauthorized(wrongMessage);
      return;
    }

    const wallets = await this.db.listWallets();
    for (const w of wallets) {
      if (w.kind === "watch") continue;
      const envelope = await this.db.getSecret(w.id);
      if (!envelope || envelope.kdf === "none") continue;
      try {
        openSecret(envelope, mode, { walletId: w.id, kind: w.kind });
      } catch {
        throw unauthorized(wrongMessage);
      }
      break;
    }

    if (this.db.setSetting) {
      const verifier = sealSecret(VERIFIER_PLAINTEXT, mode, VERIFIER_CONTEXT);
      await this.db.setSetting(VERIFIER_SLOT, JSON.stringify(verifier));
      await this.commit();
    }
  }

  private async hasSealedData(): Promise<boolean> {
    if (await this.db.getSetting?.(VERIFIER_SLOT)) return true;
    for (const w of await this.db.listWallets()) {
      if (w.kind === "watch") continue;
      const envelope = await this.db.getSecret(w.id);
      if (envelope && envelope.kdf !== "none") return true;
    }
    return false;
  }

  private async commit(): Promise<void> {
    await this.db.flush?.();
  }

  private requireCrypto(): CryptoMode {
    this.assertOpen();
    return this.crypto!;
  }

  private assertOpen(): void {
    if (this.locked || !this.crypto) {
      throw unauthorized("Keystore is locked — pass password to GrayClient wallet ops");
    }
  }

  async listWallets(): Promise<GrayWalletMeta[]> {
    const all = await this.db.listWallets();
    return all.map((w) => ({
      id: w.id,
      label: w.label,
      kind: w.kind,
      ...(w.paths ? { paths: w.paths } : {}),
      createdAt: w.createdAt,
      updatedAt: w.updatedAt,
    }));
  }

  /** Plaintext account/address rows (no decrypt). */
  listAccounts(walletId: string): Promise<StoredAccountMeta[]> {
    return this.db.listAccounts(walletId);
  }

  async getWallet(id: string): Promise<GrayWalletSnapshot | null> {
    this.assertOpen();
    const meta = await this.db.getWallet(id);
    if (!meta) return null;

    const accounts = await this.db.listAccounts(id);
    const slots = await this.db.listSlots(id);

    let secret: GrayWalletSecret;
    if (meta.kind === "watch") {
      secret = { kind: "watch" };
    } else {
      const crypto = this.requireCrypto();
      const context: EnvelopeContext = { walletId: id, kind: meta.kind };
      const envelope = await this.db.requireSecret(id);
      const json = openSecret(envelope, crypto, context);
      const raw = JSON.parse(json) as WalletSecret;
      if (raw.kind === "mnemonic") {
        secret = {
          kind: "mnemonic",
          mnemonic: raw.mnemonic,
          ...(raw.bip39Passphrase
            ? { bip39Passphrase: raw.bip39Passphrase }
            : {}),
        };
      } else if (raw.kind === "native_monero") {
        secret = {
          kind: "native_monero",
          mnemonic: raw.mnemonic,
          seedType: raw.seedType,
          ...(raw.birthdayUnix !== undefined
            ? { birthdayUnix: raw.birthdayUnix }
            : {}),
        };
      } else {
        secret = {
          kind: "private_key",
          privateKey: raw.privateKey,
          chainId: raw.chainId,
        };
      }
    }

    const storedAccounts: GrayStoredAccount[] = slots.map((s) => ({
      id: s.id,
      index: s.index,
      ...(s.label ? { label: s.label } : {}),
      ...(s.monero ? { monero: s.monero } : {}),
      ...(s.subaddresses?.length ? { subaddresses: s.subaddresses } : {}),
    }));

    if (!storedAccounts.length) {
      const seen = new Map<string, GrayStoredAccount>();
      for (const a of accounts) {
        const slotId = a.slotId ?? a.id;
        if (!seen.has(slotId)) {
          seen.set(slotId, {
            id: slotId,
            index: a.index,
            ...(a.label ? { label: a.label } : {}),
          });
        }
      }
      storedAccounts.push(...seen.values());
    }

    const chains: GrayStoredChain[] = accounts.map((a) => ({
      id: a.id,
      accountId: a.slotId ?? a.id,
      chainId: a.chainId,
      address: a.address,
      index: a.index,
      path: a.path,
      family: a.family,
      ...(a.label ? { label: a.label } : {}),
      ...(a.allAddresses?.length ? { allAddresses: a.allAddresses } : {}),
    }));

    return {
      id: meta.id,
      label: meta.label,
      kind: meta.kind,
      ...(meta.paths ? { paths: meta.paths } : {}),
      ...(meta.enabledChains ? { enabledChains: meta.enabledChains } : {}),
      accounts: storedAccounts,
      chains,
      secret,
      createdAt: meta.createdAt,
      updatedAt: meta.updatedAt,
    };
  }

  async putWallet(snapshot: GrayWalletSnapshot): Promise<void> {
    this.assertOpen();
    const now = new Date().toISOString();
    const existing = await this.db.getWallet(snapshot.id);

    // Plaintext wallet row first (SQLite FK requires parent before secrets)
    const meta: StoredWalletMeta = {
      id: snapshot.id,
      label: snapshot.label,
      kind: snapshot.kind,
      ...(snapshot.enabledChains
        ? { enabledChains: snapshot.enabledChains }
        : {}),
      ...(snapshot.paths ? { paths: snapshot.paths } : {}),
      createdAt: existing?.createdAt ?? snapshot.createdAt ?? now,
      updatedAt: now,
    };
    await this.db.upsertWallet(meta);

    // Secret only (mnemonic / private key / native Monero) — sealed when encryption on
    if (snapshot.secret.kind !== "watch") {
      let secret: WalletSecret;
      if (snapshot.secret.kind === "mnemonic") {
        secret = {
          v: 1,
          kind: "mnemonic",
          mnemonic: snapshot.secret.mnemonic,
          ...(snapshot.secret.bip39Passphrase
            ? { bip39Passphrase: snapshot.secret.bip39Passphrase }
            : {}),
        };
      } else if (snapshot.secret.kind === "native_monero") {
        secret = {
          v: 1,
          kind: "native_monero",
          mnemonic: snapshot.secret.mnemonic,
          seedType: snapshot.secret.seedType,
          ...(snapshot.secret.birthdayUnix !== undefined
            ? { birthdayUnix: snapshot.secret.birthdayUnix }
            : {}),
        };
      } else {
        secret = {
          v: 1,
          kind: "private_key",
          privateKey: snapshot.secret.privateKey,
          chainId: snapshot.secret.chainId,
        };
      }
      const envelope = sealSecret(JSON.stringify(secret), this.requireCrypto(), {
        walletId: snapshot.id,
        kind: snapshot.kind,
      });
      await this.db.setSecret(snapshot.id, envelope);
    }

    const prevSlots = await this.db.listSlots(snapshot.id);
    const prevSlotMap = new Map(prevSlots.map((s) => [s.id, s]));
    await this.db.replaceSlots(
      snapshot.id,
      snapshot.accounts.map((a) => {
        const old = prevSlotMap.get(a.id);
        const row: StoredSlotMeta = {
          id: a.id,
          walletId: snapshot.id,
          index: a.index,
          createdAt: old?.createdAt ?? now,
        };
        if (a.label !== undefined) row.label = a.label;
        if (a.monero !== undefined) row.monero = a.monero;
        else if (old?.monero) row.monero = old.monero;
        if (a.subaddresses !== undefined) row.subaddresses = a.subaddresses;
        else if (old?.subaddresses?.length) row.subaddresses = old.subaddresses;
        return row;
      }),
    );

    const prevAccounts = await this.db.listAccounts(snapshot.id);
    const prevMap = new Map(prevAccounts.map((a) => [a.id, a]));
    await this.db.replaceAccounts(
      snapshot.id,
      snapshot.chains.map((c) => {
        const row: StoredAccountMeta = {
          id: c.id,
          walletId: snapshot.id,
          chainId: c.chainId,
          address: c.address,
          index: c.index,
          path: c.path,
          family: c.family,
          slotId: c.accountId,
          createdAt: prevMap.get(c.id)?.createdAt ?? now,
        };
        if (c.label !== undefined) row.label = c.label;
        if (c.allAddresses?.length) {
          row.allAddresses = c.allAddresses;
        } else {
          const prev = prevMap.get(c.id)?.allAddresses;
          if (prev?.length) row.allAddresses = prev;
        }
        return row;
      }),
    );
    await this.commit();
  }

  async deleteWallet(walletId: string): Promise<void> {
    this.assertOpen();
    await this.db.deleteWallet(walletId);
    await this.commit();
  }

  async renameWallet(walletId: string, label: string): Promise<void> {
    // Plaintext meta — allowed while locked
    const meta = await this.db.getWallet(walletId);
    if (!meta) {
      throw new GrayError({
        code: "not_found",
        message: `Wallet not found: ${walletId}`,
      });
    }
    await this.db.upsertWallet({
      ...meta,
      label: label.trim() || meta.label,
      updatedAt: new Date().toISOString(),
    });
    await this.commit();
  }

  /**
   * Wipe all wallets + secrets from local DB.
   * With encryption: requires the PIN (works while locked). Leaves keystore locked.
   * With `encryption: false`: no password needed.
   */
  async reset(input?: { password?: string }): Promise<void> {
    if (this.authMode === "none") {
      await this.db.clearAll();
      await this.commit();
      this.crypto = { mode: "none" };
      this.locked = false;
      return;
    }
    if (this.authMode !== "password") {
      throw new GrayError({
        code: "invalid_argument",
        message:
          "reset requires a password-mode keystore — create with { password }",
      });
    }
    if (!input?.password) {
      throw new GrayError({
        code: "invalid_argument",
        message: "password required to reset keystore",
      });
    }
    const keyring = new PasswordKeyring(input.password);
    try {
      await this.verifyCredentials({ mode: "keyring", keyring }, "wrong password");
    } finally {
      keyring.clear();
    }
    await this.db.clearAll();
    await this.commit();
    this.lock();
  }
}

async function loadOrCreateMasterKey(input: {
  adapter: KeystoreAdapter | null;
  store: KeystoreStore;
  prefix: string;
  hasSealedData: () => Promise<boolean>;
}): Promise<Uint8Array> {
  const parse = (hex: string, where: string): Uint8Array => {
    const key = fromHex(hex);
    if (key.length !== 32) {
      throw new GrayError({
        code: "internal",
        message: `Corrupt master key in ${where}`,
        httpStatus: 500,
      });
    }
    return key;
  };
  const refuseIfSealed = async () => {
    if (await input.hasSealedData()) {
      throw unauthorized(
        "Master key not found, but sealed secrets exist — refusing to create a new key that could never decrypt them. Restore the master key storage.",
      );
    }
  };

  if (input.adapter) {
    const slot = `${input.prefix}/${MASTER_KEY_SLOT}`;
    const existing = await input.adapter.getItem(slot);
    if (existing) return parse(existing, "adapter");
    await refuseIfSealed();
    const key = randomKey(32);
    await input.adapter.setItem(slot, toHex(key));
    return key;
  }

  // SQLite settings table (plaintext master key — only with insecure: true)
  if (input.store.getSetting && input.store.setSetting) {
    const existing = await input.store.getSetting(MASTER_KEY_SLOT);
    if (existing) return parse(existing, "store");
    await refuseIfSealed();
    const key = randomKey(32);
    await input.store.setSetting(MASTER_KEY_SLOT, toHex(key));
    await input.store.flush?.();
    return key;
  }

  throw unauthorized(
    "Cannot create master key — pass password, encryptionKey, or masterKeyAdapter",
  );
}

export type { GrayChainId };
