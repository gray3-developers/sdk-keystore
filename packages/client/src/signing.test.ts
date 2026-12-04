import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { describe, it } from "node:test";
import { SigningKey, Wallet, computeAddress, recoverAddress, verifyMessage } from "ethers";
import { ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { base58 } from "@scure/base";
import { GrayError, type ChainFamily, type GrayChainId } from "@gray3/core";
import { KeyVault } from "./vault.js";
import {
  bitcoinMessageDigest,
  chainSupportsLocalSign,
  chainSupportsMessageSign,
  nep413Digest,
  signMessage,
  suiPersonalMessageDigest,
  tronMessageDigest,
} from "./signing.js";
import { hexToBytes } from "./util.js";
import type { WalletAccount } from "./types.js";

function accountWithKey(
  chainId: GrayChainId,
  family: ChainFamily,
  address: string,
  key: Uint8Array,
): { vault: KeyVault; account: WalletAccount } {
  const vault = new KeyVault();
  const id = `test:${chainId}`;
  vault.setImportedKey(id, key);
  return {
    vault,
    account: { id, chainId, address, index: 0, path: "", family } as WalletAccount,
  };
}

const KEY = hexToBytes("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");

function wifToKey(wif: string): Uint8Array {
  const raw = base58.decode(wif);
  return raw.slice(1, 33);
}

describe("signMessage standards", () => {
  it("EVM: EIP-191 personal_sign recovers the account", async () => {
    const address = new Wallet("0x" + Buffer.from(KEY).toString("hex")).address;
    const { vault, account } = accountWithKey("ethereum", "evm", address, KEY);
    const r = await signMessage({ vault, account, message: "hello gray" });
    assert.equal(r.standard, "eip191");
    assert.equal(verifyMessage("hello gray", r.signature), address);
  });

  it("Tron: TIP-191 digest + 27/28 recovery byte", async () => {
    const evm = computeAddress(new SigningKey("0x" + Buffer.from(KEY).toString("hex")).publicKey);
    const { vault, account } = accountWithKey("tron", "tron", "TXXX", KEY);
    const r = await signMessage({ vault, account, message: "hello gray" });
    assert.equal(r.standard, "tip191");
    const v = Number.parseInt(r.signature.slice(-2), 16);
    assert.ok(v === 27 || v === 28);
    assert.equal(recoverAddress(tronMessageDigest("hello gray"), r.signature), evm);
    // Digest is keccak256("\x19TRON Signed Message:\n" + len + msg), not the EIP-191 prefix.
    assert.notEqual(
      Buffer.from(tronMessageDigest("hello gray")).toString("hex"),
      (await import("ethers")).hashMessage("hello gray").slice(2),
    );
  });

  it("Bitcoin: legacy signed message matches the bitcoinjs-message vector", async () => {
    const key = wifToKey("L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1");
    const { vault, account } = accountWithKey(
      "bitcoin",
      "utxo",
      "1F3sAm6ZtwLAUnj7d38pGFxtP3RVEvtsbV",
      key,
    );
    const r = await signMessage({
      vault,
      account,
      message: "This is an example of a signed message.",
    });
    assert.equal(r.standard, "bip137");
    assert.equal(
      r.signature,
      "H9L5yLFjti0QTHhPyFrZCT1V/MMnBtXKmoiKDZ78NDBjERki6ZTQZdSMCtkgoNmp17By9ItJr8o7ChX0XxY91nk=",
    );
  });

  it("Bitcoin: native segwit uses BIP-137 header 39+recid; signature recovers the key", async () => {
    const pub = secp256k1.getPublicKey(KEY, true);
    const { vault, account } = accountWithKey("bitcoin", "utxo", "bc1qexample", KEY);
    const r = await signMessage({ vault, account, message: "gray" });
    const raw = Buffer.from(r.signature, "base64");
    assert.equal(raw.length, 65);
    const recid = raw[0]! - 39;
    assert.ok(recid >= 0 && recid <= 3);
    const sig = secp256k1.Signature.fromCompact(raw.subarray(1)).addRecoveryBit(recid);
    const recovered = sig.recoverPublicKey(bitcoinMessageDigest("Bitcoin Signed Message:\n", "gray"));
    assert.deepEqual(recovered.toRawBytes(true), pub);
  });

  it("Bitcoin: Taproot addresses are rejected (BIP-322 not implemented)", async () => {
    const { vault, account } = accountWithKey("bitcoin", "utxo", "bc1pexample", KEY);
    await assert.rejects(signMessage({ vault, account, message: "x" }), (e: unknown) =>
      e instanceof GrayError && e.code === "unsupported_capability",
    );
  });

  it("Cosmos: ADR-036 amino sign doc", async () => {
    const { vault, account } = accountWithKey("cosmos", "cosmos", "cosmos1signer", KEY);
    const r = await signMessage({ vault, account, message: "hello" });
    assert.equal(r.standard, "adr036");
    const doc =
      '{"account_number":"0","chain_id":"","fee":{"amount":[],"gas":"0"},"memo":"",' +
      '"msgs":[{"type":"sign/MsgSignData","value":{"data":"aGVsbG8=","signer":"cosmos1signer"}}],' +
      '"sequence":"0"}';
    const digest = sha256(new TextEncoder().encode(doc));
    const sig = Buffer.from(r.signature, "base64");
    const pub = Buffer.from(r.publicKey!, "base64");
    assert.deepEqual(new Uint8Array(pub), secp256k1.getPublicKey(KEY, true));
    assert.ok(secp256k1.verify(sig, digest, pub));
  });

  it("NEAR: NEP-413 requires recipient and signs sha256(tag ‖ borsh payload)", async () => {
    const seed = KEY;
    const { vault, account } = accountWithKey("near", "near", "alice.near", seed);
    await assert.rejects(signMessage({ vault, account, message: "hi" }), GrayError);
    const nonce = new Uint8Array(32).fill(7);
    const r = await signMessage({
      vault,
      account,
      message: "hi",
      options: { recipient: "app.near", nonce },
    });
    assert.equal(r.standard, "nep413");
    assert.equal(r.nonce, Buffer.from(nonce).toString("base64"));
    // Independent Borsh encoding of the NEP-413 payload.
    const enc = (s: string) => {
      const b = Buffer.from(s, "utf8");
      const l = Buffer.alloc(4);
      l.writeUInt32LE(b.length);
      return Buffer.concat([l, b]);
    };
    const tag = Buffer.alloc(4);
    tag.writeUInt32LE(2147484061);
    const expected = sha256(
      Buffer.concat([tag, enc("hi"), Buffer.from(nonce), enc("app.near"), Buffer.from([0])]),
    );
    assert.deepEqual(nep413Digest({ message: "hi", nonce, recipient: "app.near" }), expected);
    const pub = ed25519.getPublicKey(seed);
    assert.ok(ed25519.verify(Buffer.from(r.signature, "base64"), expected, pub));
    assert.equal(r.publicKey, "ed25519:" + base58.encode(pub));
  });

  it("Algorand: signs \"MX\" ‖ message", async () => {
    const { vault, account } = accountWithKey("algorand", "algorand", "ALGO", KEY);
    const r = await signMessage({ vault, account, message: "hello" });
    assert.ok(
      ed25519.verify(
        Buffer.from(r.signature, "base64"),
        Buffer.from("MXhello"),
        ed25519.getPublicKey(KEY),
      ),
    );
  });

  it("Sui: personal message intent digest + serialized signature", async () => {
    const { vault, account } = accountWithKey("sui", "sui", "0xsui", KEY);
    const r = await signMessage({ vault, account, message: "hello" });
    const ser = Buffer.from(r.signature, "base64");
    assert.equal(ser.length, 97);
    assert.equal(ser[0], 0);
    const pub = ser.subarray(65);
    assert.deepEqual(new Uint8Array(pub), ed25519.getPublicKey(KEY));
    const digest = suiPersonalMessageDigest(Buffer.from("hello"));
    assert.ok(ed25519.verify(ser.subarray(1, 65), digest, pub));
  });

  it("Stellar: SEP-53 sha256(\"Stellar Signed Message:\\n\" ‖ message)", async () => {
    const { vault, account } = accountWithKey("stellar", "stellar", "GSTELLAR", KEY);
    const r = await signMessage({ vault, account, message: "Hello, World!" });
    const digest = sha256(Buffer.from("Stellar Signed Message:\nHello, World!"));
    assert.ok(ed25519.verify(Buffer.from(r.signature, "base64"), digest, ed25519.getPublicKey(KEY)));
  });

  it("Kaspa: kaspa-wasm message signature verifies", async () => {
    const { vault, account } = accountWithKey("kaspa", "kaspa", "kaspa:q", KEY);
    const r = await signMessage({ vault, account, message: "hello" });
    const kaspa = createRequire(import.meta.url)("kaspa-wasm32-sdk") as {
      verifyMessage: (v: { message: string; signature: string; publicKey: string }) => boolean;
      PrivateKey: new (hex: string) => { toPublicKey: () => { toString: () => string } };
    };
    const pub = new kaspa.PrivateKey(Buffer.from(KEY).toString("hex")).toPublicKey().toString();
    assert.equal(kaspa.verifyMessage({ message: "hello", signature: r.signature, publicKey: pub }), true);
  });

  it("chains without a standard throw unsupported_capability", async () => {
    for (const [chainId, family] of [
      ["gram", "gram"],
      ["aptos", "aptos"],
      ["polkadot", "polkadot"],
      ["cardano", "cardano"],
      ["xrpl", "xrpl"],
      ["filecoin", "filecoin"],
      ["zcash", "utxo"],
    ] as const) {
      const { vault, account } = accountWithKey(chainId, family, "x", KEY);
      assert.equal(chainSupportsMessageSign(chainId), false);
      await assert.rejects(signMessage({ vault, account, message: "x" }), (e: unknown) =>
        e instanceof GrayError && e.code === "unsupported_capability",
      );
    }
  });
});

describe("capability reporting", () => {
  it("chainSupportsLocalSign is an explicit family allowlist", () => {
    assert.equal(chainSupportsLocalSign("ethereum"), true);
    assert.equal(chainSupportsLocalSign("solana"), true);
    assert.equal(chainSupportsLocalSign("monero"), false);
    assert.equal(chainSupportsLocalSign("bitcoin"), false);
    assert.equal(chainSupportsLocalSign("not-a-chain" as GrayChainId), false);
  });

  it("chainSupportsMessageSign", () => {
    assert.equal(chainSupportsMessageSign("ethereum"), true);
    assert.equal(chainSupportsMessageSign("bitcoin"), true);
    assert.equal(chainSupportsMessageSign("bitcoincash"), true);
    assert.equal(chainSupportsMessageSign("monero"), false);
  });
});
