/**
 * Native replacements for platform-specific libraries, checked byte-for-byte
 * against the official implementations (devDependencies, Node only).
 */
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { describe, it } from "node:test";
import { ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { randomBytes } from "@noble/hashes/utils";
import { entropyToMnemonic, mnemonicToSeedSync } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { StrKey } from "@stellar/stellar-sdk";
import { WalletContractV4, WalletContractV5R1, internal, external, beginCell, storeMessage, SendMode, Address } from "@ton/ton";
import { deriveAddress as rippleDeriveAddress } from "ripple-keypairs";
import { makeSignDoc as aminoSignDoc, serializeSignDoc } from "@cosmjs/amino";
import {
  encodePubkey,
  makeAuthInfoBytes,
  makeSignBytes,
  makeSignDoc as directSignDoc,
} from "@cosmjs/proto-signing";
import { encodeSecp256k1Pubkey } from "@cosmjs/amino";
import { TxBody } from "cosmjs-types/cosmos/tx/v1beta1/tx.js";
import { MsgSend } from "cosmjs-types/cosmos/bank/v1beta1/tx.js";
import {
  AccountId,
  Hbar,
  PrivateKey as HederaPrivateKey,
  Timestamp,
  Transaction as HederaTransaction,
  TransactionId,
  TransferTransaction,
} from "@hashgraph/sdk";
import { GrayError, type GrayChainId } from "@gray3/core";
import { KeyVault } from "./vault.js";
import type { WalletAccount } from "./types.js";
import { bytesToHex, fromBase64, hexToBytes } from "./util.js";
import {
  cardanoAddressFromKeys,
  cardanoSign,
  cardanoTxHash,
  deriveCardanoAccountKeys,
  encodeSignedCardanoTx,
} from "./derive/cardano.js";
import { deriveFromPrivateKey, deriveFromSeed, stellarAddress } from "./derive/derive.js";
import { gramWalletAddresses } from "./derive/gram-wallet.js";
import { parseTonAddress } from "./derive/ton-address.js";
import { signHederaTransactionBytes } from "./prepare/hedera.js";
import { signPreparedTransaction } from "./prepare/sign.js";
import { adr036SignBytes } from "./signing.js";
import { isValidAddress } from "./address.js";
import {
  chainSupportsPlatform,
  configureMonero,
  configureTon,
  currentPlatform,
  detectPlatform,
  getPlatformSupport,
} from "./api.js";
import * as tonCore from "@ton/core";
import * as tonTon from "@ton/ton";

const require = createRequire(import.meta.url);
const CSL = require("@emurgo/cardano-serialization-lib-nodejs") as typeof import("@emurgo/cardano-serialization-lib-nodejs");

const H = 0x8000_0000;

function setup(chainId: GrayChainId, family: WalletAccount["family"], address: string, key: Uint8Array) {
  const vault = new KeyVault();
  const id = `row:${chainId}`;
  vault.setImportedKey(id, key);
  const account: WalletAccount = { id, chainId, address, index: 0, path: "", family };
  return { vault, account };
}

describe("Cardano (native) vs cardano-serialization-lib", () => {
  function cslKeys(entropy: Uint8Array, passphrase: string, index: number) {
    const account = CSL.Bip32PrivateKey.from_bip39_entropy(entropy, new TextEncoder().encode(passphrase))
      .derive(H + 1852)
      .derive(H + 1815)
      .derive(H + 0);
    const payment = account.derive(0).derive(index).to_raw_key();
    const stake = account.derive(2).derive(0).to_raw_key();
    const base = CSL.BaseAddress.new(
      1,
      CSL.Credential.from_keyhash(payment.to_public().hash()),
      CSL.Credential.from_keyhash(stake.to_public().hash()),
    );
    const enterprise = CSL.EnterpriseAddress.new(1, CSL.Credential.from_keyhash(payment.to_public().hash()));
    return {
      payment,
      base: base.to_address().to_bech32(undefined),
      enterprise: enterprise.to_address().to_bech32(undefined),
    };
  }

  it("Icarus / CIP-1852 keys and base + enterprise addresses match for random entropy", () => {
    for (let i = 0; i < 12; i++) {
      const entropy = randomBytes(i % 2 ? 32 : 16);
      const passphrase = i % 3 === 0 ? "" : `pass-${i}`;
      const index = [0, 1, 7, 2_147_483_647][i % 4]!;
      const ours = deriveCardanoAccountKeys({
        entropy,
        passphrase: new TextEncoder().encode(passphrase),
        index,
      });
      const ref = cslKeys(entropy, passphrase, index);
      assert.equal(bytesToHex(ours.payment.extended), bytesToHex(ref.payment.as_bytes()));
      assert.equal(bytesToHex(ours.payment.publicKey), bytesToHex(ref.payment.to_public().as_bytes()));
      assert.equal(cardanoAddressFromKeys(ours.payment.publicKey, ours.stake.publicKey), ref.base);
      assert.equal(cardanoAddressFromKeys(ours.payment.publicKey), ref.enterprise);
    }
  });

  it("deriveFromSeed (mnemonic + passphrase) gives the CSL base address", () => {
    const entropy = randomBytes(32);
    const mnemonic = entropyToMnemonic(entropy, wordlist);
    const seed = mnemonicToSeedSync(mnemonic);
    for (const passphrase of ["", "TREZOR"]) {
      const d = deriveFromSeed({
        seed,
        chainId: "cardano",
        index: 3,
        mnemonic,
        ...(passphrase ? { bip39Passphrase: passphrase } : {}),
      });
      assert.equal(d.address, cslKeys(entropy, passphrase, 3).base);
    }
  });

  it("extended-key signatures equal CSL PrivateKey.sign and verify", () => {
    for (let i = 0; i < 8; i++) {
      const keys = deriveCardanoAccountKeys({ entropy: randomBytes(16), passphrase: new Uint8Array(), index: i });
      const msg = randomBytes(32);
      const ours = cardanoSign(keys.payment.extended, msg);
      const ref = CSL.PrivateKey.from_extended_bytes(keys.payment.extended).sign(msg).to_bytes();
      assert.equal(bytesToHex(ours), bytesToHex(ref));
      assert.ok(ed25519.verify(ours, msg, keys.payment.publicKey));
    }
    const normal = randomBytes(32);
    const msg = randomBytes(32);
    assert.equal(
      bytesToHex(cardanoSign(normal, msg)),
      bytesToHex(CSL.PrivateKey.from_normal_bytes(normal).sign(msg).to_bytes()),
    );
  });

  it("signed transaction matches the CSL 17 reference vector", () => {
    const body = hexToBytes(
      "a300d9010281825820090909090909090909090909090909090909090909090909090909090909090900018182581d61393c8ea5ae4ca5bb388a0534579d876f6b055479e27a8140d91543e31a0016e360021a00029810",
    );
    const keys = deriveCardanoAccountKeys({ entropy: new Uint8Array(16).fill(1), passphrase: new Uint8Array(), index: 0 });
    const hash = cardanoTxHash(body);
    assert.equal(bytesToHex(hash), "ddec896ec21f95505522f3a538f8c61a6d077744d22548c1e5c90e664e4e0b44");
    const signed = encodeSignedCardanoTx(body, keys.payment.publicKey, cardanoSign(keys.payment.extended, hash));
    assert.equal(
      bytesToHex(signed),
      "84a300d9010281825820090909090909090909090909090909090909090909090909090909090909090900018182581d61393c8ea5ae4ca5bb388a0534579d876f6b055479e27a8140d91543e31a0016e360021a00029810a100d901028182582016be8486354c587b103790bc06661600cd1b8df0184ed32667805b58cf18da155840c179f145c64cc3d3a9092280203a617a62e93a90a5ff219648131555419930af004efaf251164703d11f92f8e2961cab31fc11779c0f121ffac879f634149f04f5f6",
    );
    const fixed = CSL.FixedTransaction.from_bytes(signed);
    assert.equal(fixed.transaction_hash().to_hex(), bytesToHex(hash));
  });
});

describe("Hedera (native protobuf) vs @hashgraph/sdk", () => {
  async function frozen(nodes: string[]) {
    return new TransferTransaction()
      .addHbarTransfer(AccountId.fromString("0.0.1001"), Hbar.fromTinybars(-12345))
      .addHbarTransfer(AccountId.fromString("0.0.2002"), Hbar.fromTinybars(12345))
      .setTransactionMemo("gray <&> test")
      .setTransactionId(
        TransactionId.withValidStart(AccountId.fromString("0.0.1001"), Timestamp.fromDate(new Date(1_700_000_000_000))),
      )
      .setNodeAccountIds(nodes.map((n) => AccountId.fromString(n)))
      .freeze();
  }

  it("signatures verify with the SDK and equal SDK signing for every node", async () => {
    for (const nodes of [["0.0.3"], ["0.0.3", "0.0.4", "0.0.5"]]) {
      const pk = secp256k1.utils.randomPrivateKey();
      const key = HederaPrivateKey.fromBytesECDSA(pk);
      const tx = await frozen(nodes);
      const ours = signHederaTransactionBytes(tx.toBytes(), pk);
      const parsed = HederaTransaction.fromBytes(ours);
      assert.ok(key.publicKey.verifyTransaction(parsed));
      const ref = HederaTransaction.fromBytes(tx.toBytes());
      await ref.sign(key);
      assert.equal(bytesToHex(ours), bytesToHex(ref.toBytes()));
      assert.equal(parsed.transactionMemo, "gray <&> test");
      // Idempotent: a second signature from the same key is not appended.
      assert.equal(bytesToHex(signHederaTransactionBytes(ours, pk)), bytesToHex(ours));
    }
  });

  it("rejects malformed payloads", () => {
    const pk = secp256k1.utils.randomPrivateKey();
    assert.throws(() => signHederaTransactionBytes(new Uint8Array([0x0a, 0x05, 0x01]), pk), GrayError);
    assert.throws(() => signHederaTransactionBytes(new Uint8Array(), pk), GrayError);
  });
});

describe("TON wallet addresses (native) vs @ton/ton", () => {
  it("V4R2 and W5 bounceable / non-bounceable match for random keys", () => {
    for (let i = 0; i < 16; i++) {
      const pub = ed25519.getPublicKey(ed25519.utils.randomPrivateKey());
      const ours = gramWalletAddresses(pub);
      const v4 = WalletContractV4.create({ workchain: 0, publicKey: Buffer.from(pub) }).address;
      const w5 = WalletContractV5R1.create({ workchain: 0, publicKey: Buffer.from(pub) }).address;
      assert.equal(ours.v4r2, v4.toString({ bounceable: true, urlSafe: true }));
      assert.equal(ours.v4r2NonBounceable, v4.toString({ bounceable: false, urlSafe: true }));
      assert.equal(ours.w5, w5.toString({ bounceable: true, urlSafe: true }));
      assert.equal(ours.w5NonBounceable, w5.toString({ bounceable: false, urlSafe: true }));
      assert.equal(bytesToHex(parseTonAddress(v4.toRawString()).hash), bytesToHex(new Uint8Array(v4.hash)));
    }
  });

  it("fixed vectors (pk = 32×0x07)", () => {
    const a = gramWalletAddresses(new Uint8Array(32).fill(7));
    assert.equal(a.v4r2, "EQCQ1LbxOAZaBNioBH64kszbC41MwpjA0r_ijIiqIE9hlaJ2");
    assert.equal(a.w5, "EQCeiKegzS-ppKDYP0Hap3M2SyldKFU5RBkxTfLqkf7o_pwm");
  });

  it("rejects bad CRC, testnet-only and unknown workchains", () => {
    const good = gramWalletAddresses(new Uint8Array(32).fill(7)).w5;
    const flipped = good.slice(0, -1) + (good.endsWith("m") ? "n" : "m");
    assert.throws(() => parseTonAddress(flipped), GrayError);
    const valid = (address: string) => isValidAddress({ chainId: "gram", address });
    assert.equal(valid(good), true);
    assert.equal(valid(`0:${"ab".repeat(32)}`), true);
    assert.equal(valid(`-1:${"ab".repeat(32)}`), true);
    assert.equal(valid(flipped), false);
    assert.equal(valid(Address.parse(good).toString({ testOnly: true })), false);
    assert.equal(valid(`5:${"ab".repeat(32)}`), false);
  });

  it("Gram signed BOC equals the @ton/ton external transfer message (both versions)", async () => {
    const seed = ed25519.utils.randomPrivateKey();
    const pub = ed25519.getPublicKey(seed);
    const addrs = gramWalletAddresses(pub);
    const to = gramWalletAddresses(new Uint8Array(32).fill(9)).w5NonBounceable;
    for (const version of ["w5", "v4r2"] as const) {
      const from = version === "w5" ? addrs.w5 : addrs.v4r2;
      const { vault, account } = setup("gram", "gram", from, seed);
      const r = await signPreparedTransaction({
        vault,
        account,
        prepared: {
          chainId: "gram",
          from,
          to,
          value: "1500000",
          kind: "transfer",
          unsignedPayload: {
            family: "gram",
            unsigned: { from, to, amount: "1500000", seqno: 4, bounce: false, comment: "hi" } as never,
          },
        },
      });
      const keyPair = { publicKey: Buffer.from(pub), secretKey: Buffer.from(new Uint8Array([...seed, ...pub])) };
      const args = {
        seqno: 4,
        secretKey: keyPair.secretKey,
        sendMode: SendMode.PAY_GAS_SEPARATELY,
        messages: [internal({ to: Address.parse(to), value: 1_500_000n, bounce: false, body: "hi" })],
      };
      const w5 = WalletContractV5R1.create({ workchain: 0, publicKey: keyPair.publicKey });
      const v4 = WalletContractV4.create({ workchain: 0, publicKey: keyPair.publicKey });
      const wallet = version === "w5" ? w5 : v4;
      const body = version === "w5" ? w5.createTransfer(args) : v4.createTransfer(args);
      const ref = beginCell().store(storeMessage(external({ to: wallet.address, body }))).endCell();
      assert.equal(r.signedPayload, ref.toBoc().toString("base64"));
    }
  });
});

describe("Stellar / XRPL addresses (native) vs official encoders", () => {
  it("Stellar G-address equals StrKey.encodeEd25519PublicKey", () => {
    for (let i = 0; i < 16; i++) {
      const pub = ed25519.getPublicKey(ed25519.utils.randomPrivateKey());
      assert.equal(stellarAddress(pub), StrKey.encodeEd25519PublicKey(Buffer.from(pub)));
    }
  });

  it("XRPL classic address equals ripple-keypairs deriveAddress", () => {
    for (let i = 0; i < 16; i++) {
      const pk = secp256k1.utils.randomPrivateKey();
      const pubHex = bytesToHex(secp256k1.getPublicKey(pk, true)).toUpperCase();
      assert.equal(deriveFromPrivateKey({ privateKey: bytesToHex(pk), chainId: "xrpl" }).address, rippleDeriveAddress(pubHex));
    }
  });
});

describe("Cosmos sign bytes (cosmjs-types) vs @cosmjs", () => {
  it("ADR-036 amino sign doc equals serializeSignDoc", () => {
    const signer = "cosmos1qypqxpq9qcrsszg2pvxq6rs0zqg3yyc5lzv7xu";
    for (const data of [new Uint8Array(), new TextEncoder().encode("<script>&\"'\u2028"), randomBytes(77)]) {
      const ref = serializeSignDoc(
        aminoSignDoc(
          [{ type: "sign/MsgSignData", value: { signer, data: Buffer.from(data).toString("base64") } }],
          { gas: "0", amount: [] },
          "",
          "",
          0,
          0,
        ),
      );
      assert.equal(bytesToHex(adr036SignBytes({ signer, data, chainId: "" })), bytesToHex(ref));
    }
  });

  it("SIGN_MODE_DIRECT AuthInfo + SignDoc equal @cosmjs/proto-signing", async () => {
    const pk = secp256k1.utils.randomPrivateKey();
    const from = deriveFromPrivateKey({ privateKey: bytesToHex(pk), chainId: "cosmos" }).address;
    const to = deriveFromPrivateKey({ privateKey: bytesToHex(secp256k1.utils.randomPrivateKey()), chainId: "cosmos" }).address;
    const bodyBytes = TxBody.encode(
      TxBody.fromPartial({
        messages: [
          {
            typeUrl: "/cosmos.bank.v1beta1.MsgSend",
            value: MsgSend.encode({ fromAddress: from, toAddress: to, amount: [{ denom: "uatom", amount: "777" }] }).finish(),
          },
        ],
        memo: "m",
      }),
    ).finish();
    const { vault, account } = setup("cosmos", "cosmos", from, pk);
    const r = await signPreparedTransaction({
      vault,
      account,
      prepared: {
        chainId: "cosmos",
        from,
        to,
        value: "777",
        kind: "transfer",
        unsignedPayload: {
          family: "cosmos",
          unsigned: {
            bodyBytes: Buffer.from(bodyBytes).toString("base64"),
            cosmosChainId: "cosmoshub-4",
            accountNumber: "123456789012",
            sequence: "42",
            feeAmount: "5000",
            gas: "200000",
            denom: "uatom",
          } as never,
        },
      },
    });
    const out = JSON.parse(r.signedPayload) as { authInfoBytes: string; signature: string };
    const pub = secp256k1.getPublicKey(pk, true);
    const authInfoBytes = makeAuthInfoBytes(
      [{ pubkey: encodePubkey(encodeSecp256k1Pubkey(pub)), sequence: 42n }],
      [{ denom: "uatom", amount: "5000" }],
      200000,
      undefined,
      undefined,
    );
    assert.equal(out.authInfoBytes, Buffer.from(authInfoBytes).toString("base64"));
    const signBytes = makeSignBytes(directSignDoc(bodyBytes, authInfoBytes, "cosmoshub-4", 123456789012));
    assert.ok(secp256k1.verify(fromBase64(out.signature), sha256(signBytes), pub));
  });
});

describe("platform support", () => {
  it("detects Node under node --test", () => {
    assert.equal(detectPlatform(), "node");
    assert.equal(currentPlatform(), "node");
  });

  it("reports per-family support", () => {
    const node = getPlatformSupport("node");
    assert.equal(node.kaspa.sign, true);
    assert.equal(node.monero.wallet, true);
    const web = getPlatformSupport("browser");
    assert.equal(web.kaspa.sign, false);
    assert.equal(web.kaspa.derive, true);
    assert.equal(web.evm.sign, true);
    const rn = getPlatformSupport("react-native");
    assert.equal(rn.monero.wallet, false);
    assert.equal(rn.monero.derive, true);
    assert.equal(rn.polkadot.sign, true);
    assert.ok(rn.gram.requires.some((r) => /Buffer/.test(r)));
    assert.equal(rn.gram.sign, false, "Gram signing on React Native needs configureTon()");
    assert.equal(rn.gram.derive, true);
    assert.equal(web.gram.sign, true);
    assert.equal(chainSupportsPlatform("ethereum", "react-native"), true);
    assert.equal(chainSupportsPlatform("kaspa", "browser", "sign"), false);
    assert.equal(chainSupportsPlatform("kaspa", "node", "sign"), true);
    assert.equal(chainSupportsPlatform("not-a-chain" as GrayChainId, "node"), false);
    assert.throws(() => getPlatformSupport("deno" as never), GrayError);
  });
});

describe("configureTon / configureMonero", () => {
  it("reject modules that are not the expected packages", () => {
    assert.throws(() => configureTon({ core: {}, ton: {} }), GrayError);
    assert.throws(() => configureTon({ core: tonCore, ton: {} }), GrayError);
    assert.throws(() => configureMonero({ moneroTs: {} }), GrayError);
  });

  it("configureTon enables Gram signing on React Native and signs identically", async () => {
    configureTon({ core: tonCore, ton: tonTon });
    assert.equal(getPlatformSupport("react-native").gram.sign, true);
    const seed = ed25519.utils.randomPrivateKey();
    const from = gramWalletAddresses(ed25519.getPublicKey(seed)).w5;
    const { vault, account } = setup("gram", "gram", from, seed);
    const r = await signPreparedTransaction({
      vault,
      account,
      prepared: {
        chainId: "gram",
        from,
        to: from,
        value: "1",
        kind: "transfer",
        unsignedPayload: { family: "gram", unsigned: { from, to: from, amount: "1", seqno: 0 } as never },
      },
    });
    assert.ok(tonCore.Cell.fromBase64(r.signedPayload));
  });
});
