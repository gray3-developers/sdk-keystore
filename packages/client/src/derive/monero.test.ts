import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  deriveMoneroSubaddress,
  moneroKeysFromSpendSecret,
  moneroKeysToHex,
} from "./monero.js";
import { hexToBytes } from "../util.js";

/** Reference values produced by monero-ts 0.11 `createWalletKeys({ privateSpendKey })`. */
const SPEND = "92fc4920673395ec3e04e7ae462c2c78018457405b8a9f44b5204337672d3f0e";
const VIEW = "50a27157a032d337a6d7a851a91b73a71881b15e1cd7b6a3b94527f2c030a00a";
const VECTORS: Array<[number, number, string]> = [
  [0, 0, "43vJxmbtSKnX1hVZhWXb6A2wJ6j2XyZmnBaNp1sJvkeuRzoz5SSgcVZVPKmRPzT5AAB7ymnZomkwWBgbafvHg97gMewTMfa"],
  [0, 1, "87N3uRewyvsUhDGYrnXRe9FEWHBgUtmE7FKHZX1pLLNTGShJXxF9WLSUKCcLpMmgbNNEtbk1uyGvyKcdptuU961mCYySF7A"],
  [1, 0, "86dVz4jTFBh8HHhnQUJs7NdVz8zXLUN14HJJSQAHNeqiL3HiLsPufD4fJqWKAK382b18GkDUXDNb9TJz6J6S9bTDNHN6bCV"],
  [2, 5, "82U1BvSMUcEizC4o15Asy4iuCazt1o9R3P73FohQBtNK4Tgynxe919s7x5qnm43TQh8pt3ktf5dzFUTxprkdfgLb8dRpJTy"],
];

describe("monero subaddress derivation", () => {
  const keys = moneroKeysFromSpendSecret(hexToBytes(SPEND));

  it("derives the wallet2 view key", () => {
    assert.equal(moneroKeysToHex(keys).privateViewKey, VIEW);
  });

  for (const [major, minor, want] of VECTORS) {
    it(`(${major},${minor}) matches monero-ts`, () => {
      assert.equal(deriveMoneroSubaddress(keys, major, minor), want);
    });
  }

  it("cross-checks live against monero-ts when resolvable", async () => {
    let moneroTs: any;
    try {
      moneroTs = (await import("monero-ts")).default;
    } catch {
      return;
    }
    try {
      const w = await moneroTs.createWalletKeys({
        networkType: moneroTs.MoneroNetworkType.MAINNET,
        privateSpendKey: SPEND,
      });
      for (const [major, minor] of [[0, 2], [3, 7], [10, 0]] as const) {
        assert.equal(
          deriveMoneroSubaddress(keys, major, minor),
          await w.getAddress(major, minor),
        );
      }
    } finally {
      await moneroTs.shutdown?.();
    }
  });

  it("rejects invalid indices", () => {
    assert.throws(() => deriveMoneroSubaddress(keys, -1, 0));
    assert.throws(() => deriveMoneroSubaddress(keys, 0, 1.5));
    assert.throws(() => deriveMoneroSubaddress(keys, 0, 2 ** 32));
  });
});
