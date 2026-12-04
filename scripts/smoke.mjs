import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GrayClient } from "@gray3/client";
import { GrayKeystore, memoryAdapter } from "../dist/index.js";

const PIN = "test-pin-123";

async function smokeWithStorage(storage, label, password) {
  const client = await GrayClient.create({ storage });

  const wallet = await client.wallets.create({
    label: `Smoke-${label}`,
    paths: { evm: "m/44'/60'/0'/0/37" },
    ...(password ? { password } : {}),
  });

  const a0 = wallet.account(0);
  if (a0.path("ethereum") !== "m/44'/60'/0'/0/37") {
    throw new Error(`[${label}] custom evm path missing on Account 1`);
  }

  wallet.addAccounts(2);
  wallet.addAccount({ index: 37, label: "Account 37" });

  const a37 = wallet.account(37);
  if (a37.has("ethereum") || a37.has("base")) {
    throw new Error(`[${label}] custom-path EVM must be skipped on later accounts`);
  }
  if (!a37.has("bitcoin") || !a37.has("solana")) {
    throw new Error(`[${label}] expected non-custom families on later account`);
  }

  await new Promise((r) => setTimeout(r, 20));
  await wallet.persist();

  const client2 = await GrayClient.create({ storage });
  const list = await client2.wallets.list();
  if (!list.some((w) => w.id === wallet.id)) {
    throw new Error(`[${label}] wallet missing from list`);
  }

  const restored = await client2.wallets.open(wallet.id, {
    ...(password ? { password } : {}),
  });
  if (restored.paths.evm !== "m/44'/60'/0'/0/37") {
    throw new Error(`[${label}] wallet paths not restored`);
  }
  if (restored.account(0).path("ethereum") !== "m/44'/60'/0'/0/37") {
    throw new Error(`[${label}] restored Account 1 lost custom path`);
  }
  if (restored.account(37).has("ethereum")) {
    throw new Error(`[${label}] restored Account 37 should skip EVM`);
  }

  const addrs = await storage.listAccounts(wallet.id);
  if (!addrs.some((a) => a.chainId === "ethereum")) {
    throw new Error(`[${label}] addresses should be in plaintext meta`);
  }
  if (addrs.length < 4) {
    throw new Error(`[${label}] expected multiple chain address rows`);
  }

  wallet.renameLabel(`Renamed-${label}`);
  wallet.account(0).renameLabel("AccZero");
  await wallet.persist();
  await new Promise((r) => setTimeout(r, 20));
  const again = await GrayClient.create({ storage });
  const w2 = await again.wallets.open(wallet.id, {
    ...(password ? { password } : {}),
  });
  if (w2.label !== `Renamed-${label}`) {
    throw new Error(`[${label}] wallet renameLabel not persisted`);
  }
  if (w2.account(0).label !== "AccZero") {
    throw new Error(`[${label}] account renameLabel not persisted`);
  }

  return wallet.id;
}

// --- KV (memory) — app never calls unlock ---
const kv = await GrayKeystore.create({
  adapter: memoryAdapter(),
  password: PIN,
});
if (!kv.isLocked) throw new Error("encrypted create must start locked");
await smokeWithStorage(kv, "kv", PIN);

kv.lock();
if (!kv.isLocked) throw new Error("expected locked after lock()");
await kv.listWallets(); // plaintext OK while locked

let bad = false;
try {
  await kv.reset({ password: "wrong" });
} catch {
  bad = true;
}
if (!bad) throw new Error("reset should reject wrong password");

const kvClient = await GrayClient.create({ storage: kv });
await kvClient.wallets.reset({ password: PIN });
if ((await kv.listWallets()).length !== 0) {
  throw new Error("kv reset should clear wallets");
}
if (!kv.isLocked) throw new Error("reset should leave keystore locked");

// --- SQLite ---
const dir = mkdtempSync(join(tmpdir(), "gray-keystore-"));
const dbPath = join(dir, "wallets.db");
try {
  const sqlite = await GrayKeystore.create({
    sqlite: { path: dbPath },
    password: PIN,
  });
  await smokeWithStorage(sqlite, "sqlite", PIN);

  // Cold start — locked; client unlocks via password on ops
  const cold = await GrayKeystore.create({
    sqlite: { path: dbPath },
    password: PIN,
  });
  if (!cold.isLocked) throw new Error("create() must start locked");
  const metas = await cold.listWallets();
  if (!metas.length) throw new Error("listWallets should work while locked");

  const client = await GrayClient.create({ storage: cold });
  await client.wallets.reset({ password: PIN });
  if ((await client.wallets.list()).length !== 0) {
    throw new Error("client.wallets.reset should clear all");
  }

  // encryption: false — no PIN
  const plainPath = join(dir, "plain.db");
  const plain = await GrayKeystore.create({
    sqlite: { path: plainPath },
    encryption: false,
  });
  if (plain.isLocked) throw new Error("encryption:false should not be locked");
  if (plain.encryptionEnabled) throw new Error("encryptionEnabled should be false");
  await smokeWithStorage(plain, "plain", undefined);
  await GrayClient.create({ storage: plain }).then((c) => c.wallets.reset());
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(
  "keystore smoke ok (kv + sqlite + plain + rename + reset + client-unlock)",
);
