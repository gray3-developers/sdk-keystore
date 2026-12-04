import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import { base58check } from "@scure/base";
import { sha256 } from "@noble/hashes/sha256";
import { Transaction as EthTransaction } from "ethers";
import { GrayError, type GrayChainId } from "@gray3/core";
import { Wallet } from "./wallet.js";
import { GrayClient } from "./gray.js";
import {
  decodeCashAddr,
  deriveFromSeed,
  encodeCashAddr,
  ensurePolkadotCrypto,
} from "./derive/derive.js";
import { validateAddress } from "./address.js";
import { mnemonicToSeed } from "./mnemonic.js";
import { hexToBytes, requireDecimalString } from "./util.js";
import { findMnemonicsInSnapshots } from "./duplicates.js";
import type { GrayStorage, GrayWalletSnapshot } from "./storage.js";
import type { PreparedTx } from "./prepare/types.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

function memoryStorage(): GrayStorage & { data: Map<string, GrayWalletSnapshot> } {
  const data = new Map<string, GrayWalletSnapshot>();
  return {
    data,
    async listWallets() {
      return [...data.values()].map((s) => ({ id: s.id, label: s.label, kind: s.kind }));
    },
    async getWallet(id) {
      const s = data.get(id);
      return s ? (JSON.parse(JSON.stringify(s)) as GrayWalletSnapshot) : null;
    },
    async putWallet(s) {
      data.set(s.id, JSON.parse(JSON.stringify(s)) as GrayWalletSnapshot);
    },
    async deleteWallet(id) {
      data.delete(id);
    },
  } as GrayStorage & { data: Map<string, GrayWalletSnapshot> };
}

before(async () => {
  await ensurePolkadotCrypto();
});

describe("hexToBytes", () => {
  it("rejects non-hex and odd length instead of silently mis-parsing", () => {
    assert.deepEqual(hexToBytes("0x0aff"), Uint8Array.of(0x0a, 0xff));
    assert.deepEqual(hexToBytes("0AFF"), Uint8Array.of(0x0a, 0xff));
    for (const bad of ["0xzz", "abc", "0x0g", "12 34", "0x-1"]) {
      assert.throws(() => hexToBytes(bad), GrayError, bad);
    }
  });

  it("requireDecimalString rejects anything that is not /^\\d+$/", () => {
    assert.equal(requireDecimalString("0012", "x"), "0012");
    for (const bad of ["1e5", "-1", "1.5", "1,000", "", "0x10"]) {
      assert.throws(() => requireDecimalString(bad, "x"), GrayError, bad);
    }
  });
});

describe("Bitcoin Cash CashAddr", () => {
  it("matches the CashAddr spec vector", () => {
    // spec: 1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu ↔ bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a
    const payload = base58check(sha256).decode("1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu");
    assert.equal(
      encodeCashAddr("bitcoincash", payload.slice(1)),
      "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
    );
  });

  it("decodes and checksum-verifies CashAddr (spec vectors)", () => {
    const p2pkh = base58check(sha256).decode("1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu");
    const a = decodeCashAddr("bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a", "bitcoincash");
    assert.equal(a.type, "p2pkh");
    assert.deepEqual(a.hash, p2pkh.slice(1));
    const p2sh = base58check(sha256).decode("3CWFddi6m4ndiGyKqzYvsFYagqDLPVMTzC");
    const b = decodeCashAddr("bitcoincash:ppm2qsznhks23z7629mms6s4cwef74vcwvn0h829pq", "bitcoincash");
    assert.equal(b.type, "p2sh");
    assert.deepEqual(b.hash, p2sh.slice(1));
    assert.equal(
      decodeCashAddr("QPM2QSZNHKS23Z7629MMS6S4CWEF74VCWVY22GDX6A", "bitcoincash").type,
      "p2pkh",
    );
  });

  it("validateAddress rejects bad CashAddr checksums, prefixes and mixed case", () => {
    const good = "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a";
    assert.equal(validateAddress({ chainId: "bitcoincash", address: good }).valid, true);
    assert.equal(
      validateAddress({ chainId: "bitcoincash", address: good.slice(12) }).normalized,
      good,
    );
    assert.equal(
      validateAddress({ chainId: "bitcoincash", address: good.slice(0, -1) + "b" }).valid,
      false,
    );
    assert.equal(
      validateAddress({ chainId: "bitcoincash", address: "bchtest:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a" }).valid,
      false,
    );
    assert.equal(
      validateAddress({ chainId: "bitcoincash", address: "bitcoincash:Qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a" }).valid,
      false,
    );
    assert.equal(validateAddress({ chainId: "bitcoincash", address: "foo:bar" }).valid, false);
    assert.equal(
      validateAddress({ chainId: "bitcoincash", address: "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu" }).valid,
      true,
    );
    const ecash = encodeCashAddr("ecash", hexToBytes("76a04053bda0a88bda5177b86a15c3b29f559873"));
    assert.equal(validateAddress({ chainId: "ecash", address: ecash }).valid, true);
    assert.equal(validateAddress({ chainId: "ecash", address: good }).valid, false);
  });

  it("HD bitcoincash addresses are CashAddr", () => {
    const seed = mnemonicToSeed(MNEMONIC, "");
    const d = deriveFromSeed({ seed, chainId: "bitcoincash", index: 0 });
    assert.match(d.address, /^bitcoincash:q[0-9a-z]{41}$/);
  });

  it("fromSnapshot rejects a stored address that does not match the key", async () => {
    const storage = memoryStorage();
    const w = await Wallet.importMnemonic({ mnemonic: MNEMONIC }, storage, ["bitcoincash"]);
    const snap = (await storage.getWallet(w.id))!;
    const tampered = JSON.parse(JSON.stringify(snap)) as GrayWalletSnapshot;
    tampered.chains[0]!.address = "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu";
    assert.throws(() => Wallet.fromSnapshot(tampered, null), GrayError);
  });
});

describe("EVM private-key import", () => {
  const PK = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";

  it("gives every chain row a unique id and restores keys for all rows", async () => {
    const storage = memoryStorage();
    const w = await Wallet.importPrivateKey({ privateKey: PK, family: "evm" }, storage, [
      "ethereum",
      "base",
      "arbitrum",
    ]);
    const snap = (await storage.getWallet(w.id))!;
    const ids = snap.chains.map((c) => c.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const c of snap.chains) assert.ok(c.id.endsWith(`:${c.chainId}`));

    const reopened = Wallet.fromSnapshot(snap, null);
    for (const chainId of ["ethereum", "base", "arbitrum"] as const) {
      assert.equal(reopened.account(0).exportPrivateKey(chainId), PK);
    }
  });
});

describe("lock()", () => {
  it("zeroizes key material and blocks signing", async () => {
    const w = await Wallet.importMnemonic({ mnemonic: MNEMONIC }, null, ["ethereum"]);
    const seedRef = (w as unknown as { vault: { getSeed(): Uint8Array } }).vault.getSeed();
    await w.account(0).signMessage("x", "ethereum");
    w.lock();
    assert.equal(w.isLocked, true);
    assert.ok(seedRef.every((b) => b === 0));
    await assert.rejects(w.account(0).signMessage("x", "ethereum"), GrayError);
  });
});

describe("custom EVM chain signing (cloud prepare shape)", () => {
  it("signs with the registry evmChainId and refuses a mismatched one", async () => {
    const client = await GrayClient.create({
      chains: ["ethereum"],
      customChains: [
        {
          id: "my-fork",
          name: "My Fork",
          family: "evm",
          native: { symbol: "F", name: "Fork", decimals: 18 },
          explorer: { url: "https://explorer.example.com" },
          rpcUrl: "https://rpc.example.com",
          evmChainId: 14601,
        },
      ],
    });
    const w = await client.wallets.importMnemonic({ mnemonic: MNEMONIC });
    const from = w.account(0).address("ethereum");
    const to = "0x000000000000000000000000000000000000dEaD";
    const prepared = (evmChainId: number): PreparedTx => ({
      chainId: "my-fork" as GrayChainId,
      from,
      to,
      value: "1000",
      kind: "transfer",
      unsignedPayload: {
        family: "evm",
        unsigned: {
          type: 2,
          evmChainId,
          chainId: evmChainId,
          from,
          nonce: 7,
          to,
          value: "1000",
          data: "0x",
          gasLimit: "21000",
          maxFeePerGas: "3500000000",
          maxPriorityFeePerGas: "1500000000",
        },
      },
    });
    const signed = await w.account(0).signPreparedTransaction(prepared(14601));
    const tx = EthTransaction.from(signed.signedPayload);
    assert.equal(tx.chainId, 14601n);
    assert.equal(tx.from, from);
    assert.equal(tx.nonce, 7);
    await assert.rejects(w.account(0).signPreparedTransaction(prepared(1)), GrayError);
  });
});

describe("duplicate mnemonic detection", () => {
  it("matches normalized phrases via digest comparison", () => {
    const snap = {
      id: "w1",
      label: "A",
      kind: "mnemonic",
      accounts: [],
      chains: [],
      secret: { kind: "mnemonic", mnemonic: MNEMONIC },
    } as unknown as GrayWalletSnapshot;
    assert.equal(findMnemonicsInSnapshots([snap], `  ${MNEMONIC.toUpperCase()} `).length, 1);
    assert.equal(findMnemonicsInSnapshots([snap], MNEMONIC.replace("about", "abandon")).length, 0);
  });
});
