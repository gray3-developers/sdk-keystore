import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import { Transaction as EthTransaction, Wallet, computeAddress, SigningKey } from "ethers";
import { ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { sha3_256 } from "@noble/hashes/sha3";
import {
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction as SolTransaction,
} from "@solana/web3.js";
import { Keyring } from "@polkadot/keyring";
import { u8aToHex } from "@polkadot/util";
import { sr25519PairFromSeed, sr25519Verify } from "@polkadot/util-crypto";
import { GrayError, type ChainFamily, type GrayChainId } from "@gray3/core";
import { KeyVault } from "../vault.js";
import type { WalletAccount } from "../types.js";
import { bytesToHex, hexToBytes } from "../util.js";
import {
  deriveFromPrivateKey,
  deriveFromSeed,
  ensurePolkadotCrypto,
  sr25519PairFromSecretKey,
} from "../derive/derive.js";
import { gramWalletAddresses } from "../derive/gram-wallet.js";
import { signPreparedTransaction, signTronDigest } from "./sign.js";
import { tronAddressFromBytes } from "./verify.js";
import type { PreparedTx, TxIntent } from "./types.js";

const KEY = hexToBytes("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");

function setup(chainId: GrayChainId, family: ChainFamily, address: string, key = KEY) {
  const vault = new KeyVault();
  const id = `row:${chainId}`;
  vault.setImportedKey(id, key);
  const account: WalletAccount = { id, chainId, address, index: 0, path: "", family };
  return { vault, account };
}

function isRejected(e: unknown): boolean {
  return e instanceof GrayError && e.code === "invalid_argument" && /rejected/.test(e.message);
}

// ─── EVM ─────────────────────────────────────────────────────────────────────

describe("EVM prepared signing", () => {
  const wallet = new Wallet("0x" + bytesToHex(KEY));
  const from = wallet.address;
  const to = "0x1111111111111111111111111111111111111111";
  const base = (unsigned: Record<string, unknown>, extra: Partial<PreparedTx> = {}): PreparedTx => ({
    chainId: "base",
    from,
    to,
    value: "1000",
    kind: "transfer",
    unsignedPayload: {
      family: "evm",
      unsigned: {
        chainId: "base",
        evmChainId: 8453,
        from,
        to,
        value: "1000",
        data: "0x",
        nonce: 3,
        gasLimit: "21000",
        type: 2,
        maxFeePerGas: "100",
        maxPriorityFeePerGas: "1",
        ...unsigned,
      } as never,
    },
    ...extra,
  });

  it("signs with the EIP-155 chain id from the catalog", async () => {
    const { vault, account } = setup("base", "evm", from);
    const r = await signPreparedTransaction({ vault, account, prepared: base({}) });
    const tx = EthTransaction.from(r.signedPayload);
    assert.equal(tx.chainId, 8453n);
    assert.equal(tx.from, from);
    assert.equal(tx.to, to);
    assert.equal(tx.value, 1000n);
  });

  it("refuses payloads without evmChainId (legacy custom-chain shape)", async () => {
    const { vault, account } = setup("base", "evm", from);
    const p = base({ evmChainId: undefined, chainId: 8453 });
    await assert.rejects(signPreparedTransaction({ vault, account, prepared: p }), isRejected);
  });

  it("refuses a chain id that does not match the account chain", async () => {
    const { vault, account } = setup("base", "evm", from);
    await assert.rejects(
      signPreparedTransaction({ vault, account, prepared: base({ evmChainId: 1 }) }),
      isRejected,
    );
  });

  it("refuses recipient / value tampering vs the summary and the intent", async () => {
    const { vault, account } = setup("base", "evm", from);
    await assert.rejects(
      signPreparedTransaction({ vault, account, prepared: base({ to: "0x2222222222222222222222222222222222222222" }) }),
      isRejected,
    );
    await assert.rejects(
      signPreparedTransaction({ vault, account, prepared: base({ value: "9999" }) }),
      isRejected,
    );
    const intent: TxIntent = { kind: "transfer", chainId: "base", from, to, value: "5" };
    await assert.rejects(
      signPreparedTransaction({ vault, account, prepared: base({}), intent }),
      isRejected,
    );
  });

  it("decodes ERC-20 transfer calldata", async () => {
    const { vault, account } = setup("base", "evm", from);
    const token = "0x3333333333333333333333333333333333333333";
    const data =
      "0xa9059cbb" + to.slice(2).padStart(64, "0") + (1000n).toString(16).padStart(64, "0");
    const ok = base({ to: token, value: "0", data }, { kind: "token_transfer" });
    const intent: TxIntent = { kind: "token_transfer", chainId: "base", from, to, token, amount: "1000" };
    await signPreparedTransaction({ vault, account, prepared: ok, intent });
    const evil =
      "0xa9059cbb" +
      "4444444444444444444444444444444444444444".padStart(64, "0") +
      (1000n).toString(16).padStart(64, "0");
    await assert.rejects(
      signPreparedTransaction({
        vault,
        account,
        prepared: base({ to: token, value: "0", data: evil }, { kind: "token_transfer" }),
      }),
      isRejected,
    );
  });

  it("custom chains require the registry chain id", async () => {
    const { vault, account } = setup("ethereum", "evm", from);
    const p = base({ evmChainId: 777 }, { chainId: "my-chain" as GrayChainId });
    const r = await signPreparedTransaction({ vault, account, prepared: p, expectedEvmChainId: 777 });
    assert.equal(EthTransaction.from(r.signedPayload).chainId, 777n);
    await assert.rejects(
      signPreparedTransaction({ vault, account, prepared: p, expectedEvmChainId: 778 }),
      isRejected,
    );
  });
});

// ─── Tron ────────────────────────────────────────────────────────────────────

function varint(n: bigint): number[] {
  const out: number[] = [];
  do {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return out;
}
function field(num: number, payload: Uint8Array | bigint): number[] {
  if (typeof payload === "bigint") return [...varint(BigInt(num << 3)), ...varint(payload)];
  return [...varint(BigInt((num << 3) | 2)), ...varint(BigInt(payload.length)), ...payload];
}

function tronTransferRaw(owner: Uint8Array, to: Uint8Array, amount: bigint): Uint8Array {
  const transfer = Uint8Array.from([...field(1, owner), ...field(2, to), ...field(3, amount)]);
  const anyMsg = Uint8Array.from([
    ...field(1, new TextEncoder().encode("type.googleapis.com/protocol.TransferContract")),
    ...field(2, transfer),
  ]);
  const contract = Uint8Array.from([...field(1, 1n), ...field(2, anyMsg)]);
  return Uint8Array.from([
    ...field(1, Uint8Array.from([0xab, 0xcd])),
    ...field(4, new Uint8Array(8)),
    ...field(8, 1_700_000_000_000n),
    ...field(11, contract),
    ...field(14, 1_699_999_000_000n),
  ]);
}

describe("Tron prepared signing", () => {
  const evm = computeAddress(new SigningKey("0x" + bytesToHex(KEY)).publicKey);
  const ownerBytes = hexToBytes("41" + evm.slice(2));
  const owner = tronAddressFromBytes(ownerBytes);
  const toBytes = hexToBytes("41" + "22".repeat(20));
  const to = tronAddressFromBytes(toBytes);

  const prepared = (rawHex: string, txID: string, value = "5000"): PreparedTx => ({
    chainId: "tron",
    from: owner,
    to,
    value,
    kind: "transfer",
    unsignedPayload: {
      family: "tron",
      unsigned: { rawDataHex: rawHex, transaction: { txID, raw_data_hex: rawHex, raw_data: {} } },
    },
  });

  it("known address vector: 0x41 ‖ hash160 → base58check", () => {
    // USDT TRC-20 contract.
    assert.equal(
      tronAddressFromBytes(hexToBytes("41a614f803b6fd780986a42c78ec9c7f77e6ded13c")),
      "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
    );
    assert.equal(owner, deriveFromPrivateKey({ privateKey: bytesToHex(KEY), chainId: "tron" }).address);
  });

  it("signs sha256(raw_data) (= txID) and the signature recovers the owner", async () => {
    const raw = tronTransferRaw(ownerBytes, toBytes, 5000n);
    const txID = bytesToHex(sha256(raw));
    const { vault, account } = setup("tron", "tron", owner);
    const r = await signPreparedTransaction({ vault, account, prepared: prepared(bytesToHex(raw), txID) });
    const sigHex = (JSON.parse(r.signedPayload) as { signature: string[] }).signature[0]!;
    assert.equal(sigHex.length, 130);
    const v = Number.parseInt(sigHex.slice(128), 16);
    assert.ok(v === 27 || v === 28);
    const sig = secp256k1.Signature.fromCompact(sigHex.slice(0, 128)).addRecoveryBit(v - 27);
    const pub = sig.recoverPublicKey(hexToBytes(txID));
    assert.deepEqual(pub.toRawBytes(false), secp256k1.getPublicKey(KEY, false));
    assert.equal(signTronDigest(hexToBytes(txID), KEY), sigHex);
  });

  it("rejects a txID that is not sha256(raw_data)", async () => {
    const raw = tronTransferRaw(ownerBytes, toBytes, 5000n);
    const { vault, account } = setup("tron", "tron", owner);
    await assert.rejects(
      signPreparedTransaction({ vault, account, prepared: prepared(bytesToHex(raw), "00".repeat(32)) }),
      isRejected,
    );
  });

  it("rejects raw_data whose recipient / amount / owner differ", async () => {
    const { vault, account } = setup("tron", "tron", owner);
    const other = hexToBytes("41" + "33".repeat(20));
    for (const raw of [
      tronTransferRaw(ownerBytes, other, 5000n),
      tronTransferRaw(ownerBytes, toBytes, 5001n),
      tronTransferRaw(other, toBytes, 5000n),
    ]) {
      const p = prepared(bytesToHex(raw), bytesToHex(sha256(raw)));
      await assert.rejects(signPreparedTransaction({ vault, account, prepared: p }), isRejected);
    }
  });
});

// ─── Solana ──────────────────────────────────────────────────────────────────

describe("Solana prepared signing", () => {
  const kp = Keypair.fromSeed(KEY);
  const from = kp.publicKey.toBase58();
  const to = new PublicKey(new Uint8Array(32).fill(9)).toBase58();
  const build = (feePayer: PublicKey, lamports: number) => {
    const tx = new SolTransaction({
      feePayer,
      recentBlockhash: new PublicKey(new Uint8Array(32).fill(1)).toBase58(),
    }).add(SystemProgram.transfer({ fromPubkey: kp.publicKey, toPubkey: new PublicKey(to), lamports }));
    return Buffer.from(tx.serialize({ requireAllSignatures: false, verifySignatures: false })).toString("base64");
  };
  const prepared = (serializedMessage: string): PreparedTx => ({
    chainId: "solana",
    from,
    to,
    value: "1000",
    kind: "transfer",
    unsignedPayload: { family: "solana", unsigned: { serializedMessage, feePayer: from } },
  });

  it("signs a matching System transfer", async () => {
    const { vault, account } = setup("solana", "solana", from);
    const r = await signPreparedTransaction({ vault, account, prepared: prepared(build(kp.publicKey, 1000)) });
    const tx = SolTransaction.from(Buffer.from(r.signedPayload, "base64"));
    assert.ok(tx.verifySignatures());
  });

  it("rejects a foreign fee payer and lamport tampering", async () => {
    const { vault, account } = setup("solana", "solana", from);
    const stranger = new PublicKey(new Uint8Array(32).fill(5));
    await assert.rejects(
      signPreparedTransaction({ vault, account, prepared: prepared(build(stranger, 1000)) }),
      isRejected,
    );
    await assert.rejects(
      signPreparedTransaction({ vault, account, prepared: prepared(build(kp.publicKey, 2000)) }),
      isRejected,
    );
  });
});

// ─── NEAR ────────────────────────────────────────────────────────────────────

function borshStr(s: string): number[] {
  const b = [...Buffer.from(s, "utf8")];
  return [b.length & 0xff, (b.length >> 8) & 0xff, 0, 0, ...b];
}
function le(n: bigint, bytes: number): number[] {
  return Array.from({ length: bytes }, (_, i) => Number((n >> BigInt(8 * i)) & 0xffn));
}

describe("NEAR prepared signing", () => {
  const pub = ed25519.getPublicKey(KEY);
  const tx = (signer: string, receiver: string, deposit: bigint) =>
    Buffer.from([
      ...borshStr(signer),
      0,
      ...pub,
      ...le(1n, 8),
      ...borshStr(receiver),
      ...new Array(32).fill(0),
      1, 0, 0, 0,
      3,
      ...le(deposit, 16),
    ]).toString("base64");
  const prepared = (serializedTransaction: string): PreparedTx => ({
    chainId: "near",
    from: "alice.near",
    to: "bob.near",
    value: "10",
    kind: "transfer",
    unsignedPayload: { family: "near", unsigned: { serializedTransaction } },
  });

  it("signs a decoded Transfer that matches", async () => {
    const { vault, account } = setup("near", "near", "alice.near");
    const b64 = tx("alice.near", "bob.near", 10n);
    const r = await signPreparedTransaction({ vault, account, prepared: prepared(b64) });
    const signed = Buffer.from(r.signedPayload, "base64");
    const body = Buffer.from(b64, "base64");
    assert.ok(ed25519.verify(signed.subarray(body.length + 1), sha256(body), pub));
  });

  it("rejects wrong signer, receiver or deposit", async () => {
    const { vault, account } = setup("near", "near", "alice.near");
    for (const b64 of [
      tx("mallory.near", "bob.near", 10n),
      tx("alice.near", "mallory.near", 10n),
      tx("alice.near", "bob.near", 11n),
    ]) {
      await assert.rejects(signPreparedTransaction({ vault, account, prepared: prepared(b64) }), isRejected);
    }
  });
});

// ─── Aptos ───────────────────────────────────────────────────────────────────

describe("Aptos prepared signing", () => {
  const pub = ed25519.getPublicKey(KEY);
  const sender = new Uint8Array(32).fill(0xaa);
  const recipient = new Uint8Array(32).fill(0xbb);
  const uleb = (n: number) => [n];
  const bcsStr = (s: string) => [...uleb(s.length), ...Buffer.from(s)];
  const msg = (to: Uint8Array, amount: bigint) => {
    const one = new Uint8Array(32);
    one[31] = 1;
    const raw = [
      ...sender,
      ...le(0n, 8),
      2,
      ...one,
      ...bcsStr("aptos_account"),
      ...bcsStr("transfer"),
      0,
      2,
      32, ...to,
      8, ...le(amount, 8),
      ...le(2000n, 8),
      ...le(100n, 8),
      ...le(1n, 8),
      1,
    ];
    const prefix = sha3_256(Buffer.from("APTOS::RawTransaction"));
    return "0x" + bytesToHex(Uint8Array.from([...prefix, ...raw]));
  };
  const prepared = (signingMessage: string): PreparedTx => ({
    chainId: "aptos",
    from: "0x" + bytesToHex(sender),
    to: "0x" + bytesToHex(recipient),
    value: "500",
    kind: "transfer",
    unsignedPayload: {
      family: "move",
      unsigned: {
        scheme: "aptos",
        payload: JSON.stringify({
          encodeBody: { sender: "0x" + bytesToHex(sender) },
          signingMessage,
        }),
      },
    },
  });

  it("signs a decoded 0x1::aptos_account::transfer that matches", async () => {
    const { vault, account } = setup("aptos", "aptos", "0x" + bytesToHex(sender));
    const m = msg(recipient, 500n);
    const r = await signPreparedTransaction({ vault, account, prepared: prepared(m) });
    const sig = (JSON.parse(r.signedPayload) as { signature: { signature: string } }).signature.signature;
    assert.ok(ed25519.verify(hexToBytes(sig), hexToBytes(m), pub));
  });

  it("rejects recipient / amount tampering and non-RawTransaction messages", async () => {
    const { vault, account } = setup("aptos", "aptos", "0x" + bytesToHex(sender));
    for (const m of [msg(new Uint8Array(32).fill(0xcc), 500n), msg(recipient, 501n), "0x" + "00".repeat(80)]) {
      await assert.rejects(signPreparedTransaction({ vault, account, prepared: prepared(m) }), isRejected);
    }
  });
});

// ─── Generic ─────────────────────────────────────────────────────────────────

// ─── Gram (TON) ──────────────────────────────────────────────────────────────

describe("Gram prepared signing", () => {
  const pub = ed25519.getPublicKey(KEY);
  const addrs = gramWalletAddresses(pub);
  const to = gramWalletAddresses(new Uint8Array(32).fill(5)).w5NonBounceable;
  const prepared = (from: string, seqno: number, walletVersion?: string): PreparedTx => ({
    chainId: "gram",
    from,
    to,
    value: "1000000",
    kind: "transfer",
    unsignedPayload: {
      family: "gram",
      unsigned: { chainId: "gram", from, to, amount: "1000000", seqno, workchain: 0, bounce: false, ...(walletVersion ? { walletVersion } : {}) },
    },
  });

  async function decode(boc: string) {
    const { Cell, loadMessage, beginCell, storeMessage } = await import("@ton/core");
    const msg = loadMessage(Cell.fromBase64(boc).beginParse());
    assert.equal(msg.info.type, "external-in");
    const normalized = beginCell()
      .store(
        storeMessage(
          { info: { type: "external-in", src: null, dest: msg.info.dest, importFee: 0n }, init: null, body: msg.body },
          { forceRef: true },
        ),
      )
      .endCell();
    return { msg, hash: normalized.hash().toString("hex") };
  }

  for (const version of ["w5", "v4r2"] as const) {
    it(`${version}: signs a full external message to the wallet with its normalized hash`, async () => {
      const from = addrs[version];
      const { vault, account } = setup("gram", "gram", from);
      const r = await signPreparedTransaction({ vault, account, prepared: prepared(from, 7, version) });
      const { msg, hash } = await decode(r.signedPayload);
      const { Address } = await import("@ton/core");
      assert.ok(msg.info.type === "external-in" && msg.info.dest.equals(Address.parse(from)));
      assert.ok(!msg.init, "no state init once the wallet has sent");
      assert.match(r.txHash ?? "", /^[0-9a-f]{64}$/);
      assert.equal(r.txHash, hash);
    });
  }

  it("seqno 0 attaches the wallet code so the first transfer deploys it", async () => {
    const { vault, account } = setup("gram", "gram", addrs.w5);
    const r = await signPreparedTransaction({ vault, account, prepared: prepared(addrs.w5, 0) });
    const { msg, hash } = await decode(r.signedPayload);
    assert.ok(msg.init?.code && msg.init.data);
    assert.equal(r.txHash, hash, "hash ignores the attached init");
  });
});

describe("common checks", () => {
  it("rejects a prepared tx for another chain than the account", async () => {
    const from = new Wallet("0x" + bytesToHex(KEY)).address;
    const { vault, account } = setup("ethereum", "evm", from);
    const p: PreparedTx = {
      chainId: "base",
      from,
      to: from,
      value: "0",
      kind: "transfer",
      unsignedPayload: { family: "evm", unsigned: {} as never },
    };
    await assert.rejects(signPreparedTransaction({ vault, account, prepared: p }), isRejected);
  });
});

// ─── sr25519 (64-byte secret) ────────────────────────────────────────────────

describe("sr25519 64-byte secret keys", () => {
  before(async () => {
    await ensurePolkadotCrypto();
  });

  it("derives the same public key polkadot.js derives from the seed", () => {
    for (const fill of [1, 7, 0x42, 0xfe]) {
      const pair = sr25519PairFromSeed(new Uint8Array(32).fill(fill));
      const got = sr25519PairFromSecretKey(pair.secretKey);
      assert.equal(u8aToHex(got.publicKey), u8aToHex(pair.publicKey));
    }
  });

  it("imported 64-byte key yields the polkadot.js address", () => {
    const pair = sr25519PairFromSeed(new Uint8Array(32).fill(3));
    const keyring = new Keyring({ type: "sr25519", ss58Format: 0 });
    const expected = keyring.addFromPair(pair).address;
    const derived = deriveFromPrivateKey({ privateKey: u8aToHex(pair.secretKey), chainId: "polkadot" });
    assert.equal(derived.address, expected);
  });

  it("rejects keys that are not polkadot.js sr25519 secret keys", () => {
    const bad = new Uint8Array(64).fill(0xff);
    assert.throws(() => sr25519PairFromSecretKey(bad), GrayError);
    assert.throws(() => sr25519PairFromSecretKey(new Uint8Array(63)), GrayError);
  });

  it("signatures from the reconstructed pair verify", () => {
    const pair = sr25519PairFromSeed(new Uint8Array(32).fill(9));
    const keyring = new Keyring({ type: "sr25519" });
    const p = keyring.addFromPair(sr25519PairFromSecretKey(pair.secretKey));
    const msg = new TextEncoder().encode("gray");
    assert.ok(sr25519Verify(msg, p.sign(msg), pair.publicKey));
  });
});

// ─── BIP-39 passphrase on sr25519 / Cardano ──────────────────────────────────

describe("bip39Passphrase on polkadot / bittensor / cardano", () => {
  const mnemonic =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const seed = new Uint8Array(64);

  before(async () => {
    await ensurePolkadotCrypto();
  });

  it("polkadot matches polkadot.js SURI `phrase//0///password`", () => {
    const keyring = new Keyring({ type: "sr25519", ss58Format: 0 });
    const withPass = deriveFromSeed({ seed, chainId: "polkadot", index: 0, mnemonic, bip39Passphrase: "TREZOR" });
    const without = deriveFromSeed({ seed, chainId: "polkadot", index: 0, mnemonic });
    assert.equal(withPass.address, keyring.addFromUri(`${mnemonic}//0///TREZOR`).address);
    assert.equal(without.address, keyring.addFromUri(`${mnemonic}//0`).address);
    assert.notEqual(withPass.address, without.address);
  });

  it("bittensor honours the passphrase", () => {
    const a = deriveFromSeed({ seed, chainId: "bittensor", index: 0, mnemonic, bip39Passphrase: "x" });
    const b = deriveFromSeed({ seed, chainId: "bittensor", index: 0, mnemonic });
    assert.notEqual(a.address, b.address);
  });

  it("cardano honours the passphrase", () => {
    const a = deriveFromSeed({ seed, chainId: "cardano", index: 0, mnemonic, bip39Passphrase: "x" });
    const b = deriveFromSeed({ seed, chainId: "cardano", index: 0, mnemonic });
    assert.notEqual(a.address, b.address);
    const again = deriveFromSeed({ seed, chainId: "cardano", index: 0, mnemonic, bip39Passphrase: "x" });
    assert.equal(a.address, again.address);
  });
});
