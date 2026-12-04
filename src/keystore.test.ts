import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isGrayError } from "@gray3/core";
import type { GrayWalletSnapshot } from "@gray3/client";
import { GrayKeystore } from "./keystore.js";
import { KeystoreDb, VERIFIER_SLOT } from "./db.js";
import { memoryAdapter } from "./adapters/memory.js";
import type { KeystoreAdapter } from "./types.js";

const PIN = "pin-1234";
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const isCode = (code: string) => (e: unknown) => isGrayError(e) && e.code === code;

function snapshot(id: string, mnemonic = MNEMONIC): GrayWalletSnapshot {
  return {
    id,
    label: id,
    kind: "mnemonic",
    accounts: [{ id: `${id}-a0`, index: 0 }],
    chains: [],
    secret: { kind: "mnemonic", mnemonic },
  };
}

function mnemonicOf(s: GrayWalletSnapshot | null): string | undefined {
  return s && s.secret.kind === "mnemonic" ? s.secret.mnemonic : undefined;
}

describe("password mode", () => {
  it("enrolls a verifier, rejects a wrong PIN on cold start", async () => {
    const adapter = memoryAdapter();
    const ks = await GrayKeystore.create({ adapter, password: PIN });
    await ks.unlock(PIN);
    await ks.putWallet(snapshot("wal_a"));
    assert.ok(await adapter.getItem(`gray-keystore/setting:${VERIFIER_SLOT}`));

    const cold = await GrayKeystore.create({ adapter, password: PIN });
    await assert.rejects(cold.unlock("wrong"), isCode("unauthorized"));
    assert.equal(cold.isLocked, true);
    await cold.unlock(PIN);
    assert.equal(mnemonicOf(await cold.getWallet("wal_a")), MNEMONIC);
  });

  it("verifies the PIN even when already unlocked", async () => {
    const ks = await GrayKeystore.create({ adapter: memoryAdapter(), password: PIN });
    await ks.unlock(PIN);
    await assert.rejects(ks.unlock("wrong"), isCode("unauthorized"));
    await ks.unlock(PIN);
    assert.equal(ks.isLocked, false);
  });

  it("an envelope moved onto another wallet does not decrypt", async () => {
    const adapter = memoryAdapter();
    const db = new KeystoreDb(adapter, "gray-keystore");
    const ks = await GrayKeystore.create({ adapter, password: PIN });
    await ks.unlock(PIN);
    await ks.putWallet(snapshot("wal_a", MNEMONIC));
    await ks.putWallet(snapshot("wal_b", "legal winner thank year wave sausage worth useful legal winner thank yellow"));
    await db.setSecret("wal_b", (await db.getSecret("wal_a"))!);
    await assert.rejects(ks.getWallet("wal_b"), isCode("unauthorized"));
  });

  it("lock() makes secret reads fail until unlock", async () => {
    const ks = await GrayKeystore.create({ adapter: memoryAdapter(), password: PIN });
    await ks.unlock(PIN);
    await ks.putWallet(snapshot("wal_a"));
    ks.lock();
    await assert.rejects(ks.getWallet("wal_a"), isCode("unauthorized"));
    await assert.rejects(ks.reset({ password: "wrong" }), isCode("unauthorized"));
    await ks.reset({ password: PIN });
    assert.equal((await ks.listWallets()).length, 0);
  });
});

describe("encryptionKey mode", () => {
  it("after lock(), unlock() requires the key via unlockWithKey", async () => {
    const adapter = memoryAdapter();
    const key = new Uint8Array(32).fill(9);
    const ks = await GrayKeystore.create({ adapter, encryptionKey: key });
    await ks.unlock();
    await ks.putWallet(snapshot("wal_a"));
    ks.lock();
    await assert.rejects(ks.unlock(), isCode("unauthorized"));
    await assert.rejects(ks.unlockWithKey(new Uint8Array(32).fill(8)), isCode("unauthorized"));
    assert.equal(ks.isLocked, true);
    await ks.unlockWithKey(key);
    assert.equal(mnemonicOf(await ks.getWallet("wal_a")), MNEMONIC);
    await assert.rejects(ks.unlockWithKey(new Uint8Array(32).fill(8)), isCode("unauthorized"));
    await ks.unlockWithKey(key);
  });

  it("never falls back to a stored master key", async () => {
    const adapter = memoryAdapter();
    const ks = await GrayKeystore.create({ adapter, encryptionKey: new Uint8Array(32).fill(3) });
    await ks.unlock();
    ks.lock();
    await assert.rejects(ks.unlock(), isCode("unauthorized"));
    const keys = await adapter.getAllKeys!();
    assert.ok(!keys.some((k) => k.includes("__master_key")));
  });

  it("a different key on a cold start is rejected", async () => {
    const adapter = memoryAdapter();
    const a = await GrayKeystore.create({ adapter, encryptionKey: new Uint8Array(32).fill(1) });
    await a.unlock();
    await a.putWallet(snapshot("wal_a"));
    const b = await GrayKeystore.create({ adapter, encryptionKey: new Uint8Array(32).fill(2) });
    await assert.rejects(b.unlock(), isCode("unauthorized"));
  });
});

describe("master-key mode", () => {
  it("requires insecure: true when the key would live next to the secrets", async () => {
    const adapter = memoryAdapter();
    await assert.rejects(GrayKeystore.create({ adapter }), isCode("invalid_argument"));
    await assert.rejects(
      GrayKeystore.create({ adapter, masterKeyAdapter: adapter }),
      isCode("invalid_argument"),
    );
    const dev = await GrayKeystore.create({ adapter, insecure: true });
    await dev.unlock();
    await dev.putWallet(snapshot("wal_a"));
    assert.equal(mnemonicOf(await dev.getWallet("wal_a")), MNEMONIC);
  });

  it("does not create a fresh master key when sealed secrets exist", async () => {
    const data = memoryAdapter();
    const keychain = memoryAdapter();
    const ks = await GrayKeystore.create({ adapter: data, masterKeyAdapter: keychain });
    await ks.unlock();
    await ks.putWallet(snapshot("wal_a"));

    const lostKeychain: KeystoreAdapter = memoryAdapter();
    const cold = await GrayKeystore.create({ adapter: data, masterKeyAdapter: lostKeychain });
    await assert.rejects(cold.unlock(), isCode("unauthorized"));
    assert.deepEqual(await lostKeychain.getAllKeys!(), []);

    const ok = await GrayKeystore.create({ adapter: data, masterKeyAdapter: keychain });
    await ok.unlock();
    assert.equal(mnemonicOf(await ok.getWallet("wal_a")), MNEMONIC);
  });
});

describe("KV store", () => {
  it("serializes concurrent wallet-list writes", async () => {
    const db = new KeystoreDb(memoryAdapter(), "p");
    const now = new Date().toISOString();
    await Promise.all(
      Array.from({ length: 25 }, (_, i) =>
        db.upsertWallet({ id: `w${i}`, label: `w${i}`, kind: "watch", createdAt: now, updatedAt: now }),
      ),
    );
    assert.equal((await db.listWallets()).length, 25);
    await Promise.all([db.deleteWallet("w0"), db.deleteWallet("w1"), db.deleteWallet("w2")]);
    assert.equal((await db.listWallets()).length, 22);
  });
});

describe("sqlite (node)", () => {
  it("persists across close/reopen and enforces the verifier", async () => {
    const dir = mkdtempSync(join(tmpdir(), "gray-ks-"));
    const path = join(dir, "w.db");
    try {
      const ks = await GrayKeystore.create({ sqlite: { path }, password: PIN });
      await ks.unlock(PIN);
      await ks.putWallet(snapshot("wal_a"));
      await ks.close();
      assert.equal(ks.isLocked, true);

      const again = await GrayKeystore.create({ sqlite: { path }, password: PIN });
      await assert.rejects(again.unlock("wrong"), isCode("unauthorized"));
      await again.unlock(PIN);
      assert.equal(mnemonicOf(await again.getWallet("wal_a")), MNEMONIC);
      await again.close();

      await assert.rejects(GrayKeystore.create({ sqlite: { path } }), isCode("invalid_argument"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("web sqlite requires an explicit wasm location", async () => {
    const { openWebSqliteStore } = await import("./sqlite/web.js");
    (globalThis as { indexedDB?: unknown }).indexedDB = { open() { throw new Error("unused"); } };
    try {
      await assert.rejects(openWebSqliteStore({ name: "x" }), isCode("invalid_argument"));
    } finally {
      delete (globalThis as { indexedDB?: unknown }).indexedDB;
    }
  });
});
