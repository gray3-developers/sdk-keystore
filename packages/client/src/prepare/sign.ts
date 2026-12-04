import { ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { Keypair } from "@solana/web3.js";
import {
  Keypair as StellarKeypair,
  Transaction as StellarTransaction,
} from "@stellar/stellar-sdk/base";
import { blake2b } from "@noble/hashes/blake2b";
import { GrayError, requireChain } from "@gray3/core";
import {
  bytesToHex,
  concatBytes,
  fromBase64,
  hexToBytes,
  requireDecimalString,
  toBase64,
} from "../util.js";
import { loadKaspa, loadTon } from "../platform/loaders.js";
import { sameTonAccount } from "../derive/ton-address.js";
import {
  cardanoKeyFromBytes,
  cardanoKeyHash,
  cardanoSign,
  cardanoTxHash,
  decodeCardanoMainnetAddress,
  decodeCardanoTxBody,
  encodeSignedCardanoTx,
} from "../derive/cardano.js";
import { signHederaTransactionBytes } from "./hedera.js";
import type { WalletAccount } from "../types.js";
import type { KeyVault } from "../vault.js";
import { resolvePrivateKey } from "../keys.js";
import {
  ensurePolkadotCrypto,
  POLKADOT_SS58_PREFIX,
  BITTENSOR_SS58_PREFIX,
  sr25519PairFromSecretKey,
} from "../derive/derive.js";
import { requireGramWalletVersion } from "../derive/gram-wallet.js";
import { signEvmTransaction } from "../signing.js";
import type { PreparedTx, SignedTx, EvmUnsignedTx, TxIntent } from "./types.js";
import {
  reject,
  sameAddress,
  toBigIntStrict,
  verifyAptosSigningMessage,
  verifyEvmPrepared,
  verifyNearPrepared,
  verifyPreparedSummary,
  verifyTronPrepared,
} from "./verify.js";
import { parseSolanaTransaction, verifySolanaPrepared } from "./verify-solana.js";
import { verifySuiPrepared } from "./verify-sui.js";
import { verifyHederaPrepared } from "./verify-hedera.js";
import { verifyAlgorandPrepared } from "./verify-algorand.js";
import { verifyKaspaPrepared } from "./verify-kaspa.js";
import { Keyring } from "@polkadot/keyring";
import { compactFromU8a, hexToU8a, u8aToHex } from "@polkadot/util";
import { decodeAddress } from "@polkadot/util-crypto";
import type { SignerPayloadJSON } from "@polkadot/types/types";
import { AuthInfo, SignDoc, TxBody, TxRaw } from "cosmjs-types/cosmos/tx/v1beta1/tx.js";
import { SignMode } from "cosmjs-types/cosmos/tx/signing/v1beta1/signing.js";
import { PubKey as Secp256k1PubKey } from "cosmjs-types/cosmos/crypto/secp256k1/keys.js";
import { MsgSend } from "cosmjs-types/cosmos/bank/v1beta1/tx.js";
import type { Wallet as XrplWallet } from "xrpl";

type SignContext = {
  vault: KeyVault;
  account: WalletAccount;
  prepared: PreparedTx;
  unsigned: Record<string, unknown>;
  intent?: TxIntent;
};

/**
 * Sign a cloud-prepared transaction.
 * Flow: cloud prepare → signPreparedTransaction → cloud broadcast.
 *
 * Before signing, the decoded payload is checked against the account and the
 * PreparedTx summary (and `intent`, when given). See README "Prepared
 * transaction verification" for per-family coverage.
 */
export async function signPreparedTransaction(input: {
  vault: KeyVault;
  account: WalletAccount;
  prepared: PreparedTx;
  /** Original intent — when given, the payload must match it too. */
  intent?: TxIntent;
  /** Custom EVM chains: numeric chain id from the client's registry. */
  expectedEvmChainId?: number;
}): Promise<SignedTx> {
  const { vault, account, prepared } = input;
  const family = prepared.unsignedPayload?.family;
  const unsigned = (prepared.unsignedPayload?.unsigned ?? {}) as Record<string, unknown>;
  const customChain = input.expectedEvmChainId !== undefined;

  if (family === "monero") {
    throw new GrayError({
      code: "unsupported_capability",
      message:
        "Monero transfers use account.monero.prepareTransfer / signTransfer (view-key sync required). Cloud prepare is unsupported.",
    });
  }
  if (family === "utxo") {
    throw new GrayError({
      code: "unsupported_capability",
      message:
        "UTXO client signing is not available — use a PSBT-capable signer",
    });
  }
  if (!customChain) {
    const accountFamily = requireChain(account.chainId).family;
    const payloadFamily =
      family === "move" ? accountFamily : family;
    if (
      payloadFamily !== accountFamily ||
      (family === "move" && !["sui", "aptos", "movement"].includes(accountFamily))
    ) {
      reject(`payload family ${String(family)} does not match ${account.chainId}`);
    }
  }

  verifyPreparedSummary({
    account,
    prepared,
    family: family === "move" ? account.family : family,
    ...(input.intent ? { intent: input.intent } : {}),
    customChain,
  });

  const ctx: SignContext = {
    vault,
    account,
    prepared,
    unsigned,
    ...(input.intent ? { intent: input.intent } : {}),
  };

  switch (family) {
    case "evm":
      return signPreparedEvm(ctx, input.expectedEvmChainId);
    case "solana":
      return signPreparedSolana(ctx);
    case "tron":
      return signPreparedTron(ctx);
    case "sui":
    case "aptos":
    case "movement":
    case "move":
      return signPreparedMove(ctx);
    case "near":
      return signPreparedNear(ctx);
    case "stellar":
      return signPreparedStellar(ctx);
    case "hedera":
      return signPreparedHedera(ctx);
    case "gram":
      return signPreparedGram(ctx);
    case "polkadot":
      return signPreparedSubstrate(ctx, POLKADOT_SS58_PREFIX);
    case "bittensor":
      return signPreparedSubstrate(ctx, BITTENSOR_SS58_PREFIX);
    case "cosmos":
      return signPreparedCosmos(ctx);
    case "algorand":
      return signPreparedAlgorand(ctx);
    case "kaspa":
      return signPreparedKaspa(ctx);
    case "filecoin":
      return signPreparedFilecoin(ctx);
    case "vechain":
      return signPreparedVechain(ctx);
    case "stacks":
      return signPreparedStacks(ctx);
    case "cardano":
      return signPreparedCardano(ctx);
    case "xrpl":
      return signPreparedXrpl(ctx);
    default:
      throw new GrayError({
        code: "unsupported_capability",
        message: `signPreparedTransaction unsupported family: ${String(family)}`,
      });
  }
}

async function signPreparedEvm(
  ctx: SignContext,
  expectedEvmChainId?: number,
): Promise<SignedTx> {
  const unsigned = ctx.unsigned as unknown as EvmUnsignedTx;
  const evmChainId = verifyEvmPrepared({
    account: ctx.account,
    prepared: ctx.prepared,
    unsigned,
    ...(ctx.intent ? { intent: ctx.intent } : {}),
    ...(expectedEvmChainId !== undefined ? { expectedEvmChainId } : {}),
  });
  if (!Number.isSafeInteger(unsigned.nonce) || unsigned.nonce < 0) {
    reject("EVM nonce must be a non-negative integer");
  }
  const tx: Parameters<typeof signEvmTransaction>[0]["tx"] = {
    to: unsigned.to,
    value: toBigIntStrict(unsigned.value ?? "0", "EVM value").toString(),
    data: unsigned.data,
    chainId: evmChainId,
    nonce: unsigned.nonce,
    gasLimit: toBigIntStrict(unsigned.gasLimit, "EVM gasLimit").toString(),
  };
  if (unsigned.type === 2) {
    if (unsigned.maxFeePerGas === undefined) reject("EIP-1559 payload missing maxFeePerGas");
    tx.maxFeePerGas = toBigIntStrict(unsigned.maxFeePerGas, "maxFeePerGas").toString();
    if (unsigned.maxPriorityFeePerGas !== undefined) {
      tx.maxPriorityFeePerGas = toBigIntStrict(
        unsigned.maxPriorityFeePerGas,
        "maxPriorityFeePerGas",
      ).toString();
    }
  } else if (unsigned.gasPrice !== undefined) {
    tx.gasPrice = toBigIntStrict(unsigned.gasPrice, "gasPrice").toString();
  }
  const result = await signEvmTransaction({ vault: ctx.vault, account: ctx.account, tx });
  return { signedPayload: result.raw };
}

function signPreparedSolana(ctx: SignContext): SignedTx {
  const b64 = String(ctx.unsigned.serializedMessage ?? "");
  if (!b64) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Solana prepared tx missing serializedMessage",
    });
  }
  const parsed = parseSolanaTransaction(fromBase64(b64, "Solana serializedMessage"));
  verifySolanaPrepared({
    account: ctx.account,
    prepared: ctx.prepared,
    parsed,
    unsigned: ctx.unsigned,
    ...(ctx.intent ? { intent: ctx.intent } : {}),
  });
  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  const keypair = Keypair.fromSeed(pk.slice(0, 32));
  if (keypair.publicKey.toBase58() !== ctx.account.address) {
    reject("Solana key does not match account address");
  }
  if (parsed.kind === "legacy") {
    parsed.tx.partialSign(keypair);
    return {
      signedPayload: toBase64(
        parsed.tx.serialize({ requireAllSignatures: false, verifySignatures: false }),
      ),
    };
  }
  parsed.tx.sign([keypair]);
  return { signedPayload: toBase64(parsed.tx.serialize()) };
}

/**
 * Tron signs `sha256(raw_data)` (= txID) with secp256k1; signature is
 * r ‖ s ‖ v where v = 27 + recovery id (TronWeb / java-tron convention).
 */
function signPreparedTron(ctx: SignContext): SignedTx {
  const rawDataHex = String(ctx.unsigned.rawDataHex ?? "");
  const transaction = ctx.unsigned.transaction as Record<string, unknown> | undefined;
  if (!rawDataHex || !transaction) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Tron prepared tx missing rawDataHex/transaction",
    });
  }
  const digest = verifyTronPrepared({
    account: ctx.account,
    prepared: ctx.prepared,
    rawDataHex,
    transaction,
    unsigned: ctx.unsigned,
    ...(ctx.intent ? { intent: ctx.intent } : {}),
  });
  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  return {
    signedPayload: JSON.stringify({
      ...transaction,
      signature: [signTronDigest(digest, pk)],
    }),
  };
}

/** @internal Exposed for test vectors. */
export function signTronDigest(digest: Uint8Array, privateKey: Uint8Array): string {
  const sig = secp256k1.sign(digest, privateKey);
  return (
    bytesToHex(sig.toCompactRawBytes()) +
    (27 + (sig.recovery ?? 0)).toString(16).padStart(2, "0")
  );
}

function signPreparedMove(ctx: SignContext): SignedTx {
  const unsigned = ctx.unsigned;
  const scheme = String(unsigned.scheme ?? "aptos");
  const payload = String(unsigned.payload ?? "");
  if (!payload) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Move prepared tx missing payload",
    });
  }
  const accountFamily = ctx.account.family;
  if ((scheme === "sui") !== (accountFamily === "sui")) {
    reject(`Move scheme ${scheme} does not match ${ctx.account.chainId}`);
  }
  const pk = resolvePrivateKey(ctx.vault, ctx.account);

  if (scheme === "sui") {
    const txBytes = fromBase64(payload, "Sui payload");
    verifySuiPrepared({ account: ctx.account, prepared: ctx.prepared, txBytes, unsigned });
    const digest = blake2b(concatBytes(Uint8Array.of(0, 0, 0), txBytes), { dkLen: 32 });
    const sig = ed25519.sign(digest, pk);
    const pub = ed25519.getPublicKey(pk);
    const serialized = toBase64(concatBytes(Uint8Array.of(0x00), sig, pub));
    return {
      signedPayload: JSON.stringify({ txBytes: payload, signature: serialized }),
    };
  }

  let parsed: {
    encodeBody: Record<string, unknown>;
    signingMessage: string;
    restBase?: string;
  };
  try {
    parsed = JSON.parse(payload) as typeof parsed;
  } catch {
    throw new GrayError({
      code: "invalid_argument",
      message: "Aptos prepared payload must be JSON",
    });
  }
  if (typeof parsed.signingMessage !== "string") {
    reject("Aptos payload has no signingMessage");
  }
  const msg = hexToBytes(parsed.signingMessage);
  verifyAptosSigningMessage({
    account: ctx.account,
    prepared: ctx.prepared,
    signingMessage: msg,
    unsigned,
    ...(ctx.intent ? { intent: ctx.intent } : {}),
  });
  if (!sameAddress("aptos", parsed.encodeBody?.sender, ctx.account.address)) {
    reject("Aptos encodeBody sender is not this account");
  }
  const sig = ed25519.sign(msg, pk);
  const pub = ed25519.getPublicKey(pk);
  return {
    signedPayload: JSON.stringify({
      ...parsed.encodeBody,
      signature: {
        type: "ed25519_signature",
        public_key: "0x" + bytesToHex(pub),
        signature: "0x" + bytesToHex(sig),
      },
      ...(parsed.restBase ? { restBase: parsed.restBase } : {}),
    }),
  };
}

/**
 * Sign a cloud-prepared NEAR transfer.
 * Hash = sha256(serialized Transaction); Signature = ed25519 enum variant 0 + 64 bytes.
 */
function signPreparedNear(ctx: SignContext): SignedTx {
  const b64 = String(ctx.unsigned.serializedTransaction ?? "");
  if (!b64) {
    throw new GrayError({
      code: "invalid_argument",
      message: "NEAR prepared tx missing serializedTransaction",
    });
  }
  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  const txBytes = fromBase64(b64, "NEAR serializedTransaction");
  verifyNearPrepared({
    account: ctx.account,
    prepared: ctx.prepared,
    txBytes,
    publicKey: ed25519.getPublicKey(pk),
  });
  const digest = sha256(txBytes);
  const sig = ed25519.sign(digest, pk);
  // SignedTransaction = Transaction || Signature{ ed25519: { data: [u8;64] } }
  // Borsh enum discriminant 0 + 64-byte data.
  return { signedPayload: toBase64(concatBytes(txBytes, Uint8Array.of(0), sig)) };
}

const STELLAR_PASSPHRASES: Record<string, string> = {
  stellar: "Public Global Stellar Network ; September 2015",
};

/** Decimal XLM amount ("12.5000000") → stroops. */
function xlmToStroops(amount: string): bigint {
  const m = /^(\d+)(?:\.(\d{1,7}))?$/.exec(amount.trim());
  if (!m) return reject("Stellar amount is not a decimal");
  return BigInt(m[1]!) * 10_000_000n + BigInt((m[2] ?? "").padEnd(7, "0") || "0");
}

/**
 * Sign a cloud-prepared Stellar payment XDR.
 * Uses @stellar/stellar-sdk Keypair.fromRawEd25519Seed + Transaction.sign.
 */
function signPreparedStellar(ctx: SignContext): SignedTx {
  const xdr = String(ctx.unsigned.xdr ?? "");
  const expectedPassphrase = STELLAR_PASSPHRASES[ctx.account.chainId];
  const passphrase = String(ctx.unsigned.networkPassphrase ?? expectedPassphrase ?? "");
  if (!xdr) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Stellar prepared tx missing xdr",
    });
  }
  if (expectedPassphrase && passphrase !== expectedPassphrase) {
    reject("Stellar network passphrase does not match chain");
  }
  const tx = new StellarTransaction(xdr, passphrase);
  if (tx.source !== ctx.account.address) reject("Stellar source account is not this account");
  for (const op of tx.operations) {
    if (op.source && op.source !== ctx.account.address) {
      reject("Stellar operation source is not this account");
    }
  }
  if (ctx.prepared.kind === "transfer") {
    const ops = tx.operations;
    if (ops.length !== 1) reject("Stellar transfer must contain exactly one operation");
    const op = ops[0]!;
    const want = toBigIntStrict(ctx.prepared.value, "prepared value");
    if (op.type === "payment") {
      if (op.destination !== ctx.prepared.to) reject("Stellar destination differs from summary");
      if (!op.asset.isNative()) reject("Stellar transfer asset is not XLM");
      if (xlmToStroops(op.amount) !== want) reject("Stellar amount differs from summary");
    } else if (op.type === "createAccount") {
      if (op.destination !== ctx.prepared.to) reject("Stellar destination differs from summary");
      if (xlmToStroops(op.startingBalance) !== want) reject("Stellar amount differs from summary");
    } else {
      reject(`Stellar transfer has unexpected operation ${op.type}`);
    }
  }
  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  const kp = StellarKeypair.fromRawEd25519Seed(pk as Parameters<typeof StellarKeypair.fromRawEd25519Seed>[0]);
  tx.sign(kp);
  return { signedPayload: tx.toXDR() };
}

/**
 * Sign a cloud-prepared Hedera TransferTransaction: ECDSA secp256k1 over
 * keccak256(bodyBytes) for every node transaction (see `./hedera.ts`).
 */
function signPreparedHedera(ctx: SignContext): SignedTx {
  const b64 = String(ctx.unsigned.serializedTransaction ?? "");
  if (!b64) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Hedera prepared tx missing serializedTransaction",
    });
  }
  const txBytes = fromBase64(b64, "Hedera serializedTransaction");
  verifyHederaPrepared({ account: ctx.account, prepared: ctx.prepared, txBytes, unsigned: ctx.unsigned });
  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  const signed = signHederaTransactionBytes(txBytes, pk);
  return { signedPayload: toBase64(signed) };
}

/**
 * Sign a cloud-prepared Gram/TON transfer.
 * Supports W5 (default HD) and V4R2 — picks version from `from` address
 * (and optional `walletVersion` hint from prepare).
 * Send mode is PAY_GAS_SEPARATELY only: without IGNORE_ERRORS a failing
 * action bounces instead of silently consuming the seqno.
 */
async function signPreparedGram(ctx: SignContext): Promise<SignedTx> {
  const unsigned = ctx.unsigned;
  const to = String(unsigned.to ?? "");
  const from = String(unsigned.from ?? ctx.account.address);
  const amount = requireDecimalString(unsigned.amount ?? "", "Gram amount");
  const seqno = Number(unsigned.seqno ?? 0);
  const bounce = Boolean(unsigned.bounce ?? true);
  const hint = String(unsigned.walletVersion ?? "");

  if (!to || amount === "0" || !Number.isSafeInteger(seqno) || seqno < 0) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Gram prepared tx missing to/amount/seqno",
    });
  }
  if (ctx.prepared.kind === "transfer") {
    if (!sameTonAccount(to, ctx.prepared.to)) reject("Gram recipient differs from summary");
    if (BigInt(amount) !== toBigIntStrict(ctx.prepared.value, "prepared value")) {
      reject("Gram amount differs from summary");
    }
  }

  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  if (pk.length !== 32) {
    throw new GrayError({ code: "invalid_argument", message: "Gram signing requires a 32-byte ed25519 seed" });
  }
  const publicKeyBytes = ed25519.getPublicKey(pk);
  const version = requireGramWalletVersion(publicKeyBytes, from, hint);
  const ton = await loadTon();
  const { Address, SendMode, beginCell, internal } = ton.core;
  const B = (globalThis as unknown as { Buffer: { from(b: Uint8Array): Uint8Array } }).Buffer;
  const publicKey = B.from(publicKeyBytes) as Parameters<typeof ton.WalletContractV4.create>[0]["publicKey"];
  const secretKey = B.from(concatBytes(pk, publicKeyBytes)) as typeof publicKey;
  const comment = String(unsigned.comment ?? unsigned.memo ?? "").trim();
  const messages = [
    internal({
      to: Address.parse(to),
      value: BigInt(amount),
      bounce,
      ...(comment
        ? {
            body: beginCell()
              .storeUint(0, 32)
              .storeStringTail(comment)
              .endCell(),
          }
        : {}),
    }),
  ];
  const sendMode = SendMode.PAY_GAS_SEPARATELY;
  const signer = (() => {
    if (version === "v4r2") {
      const w = ton.WalletContractV4.create({ workchain: 0, publicKey });
      return { wallet: w, body: w.createTransfer({ seqno, secretKey, messages, sendMode }) };
    }
    const w = ton.WalletContractV5R1.create({ workchain: 0, publicKey });
    return { wallet: w, body: w.createTransfer({ seqno, secretKey, messages, sendMode }) };
  })();
  const { wallet, body } = signer;
  const { external, storeMessage } = ton.core;
  // The network accepts only a full external-in message to the wallet. seqno 0 means
  // the wallet has never sent, so it may still be undeployed: attach its code + data
  // (ignored by an already active contract).
  const signedMessage = beginCell()
    .store(storeMessage(external({ to: wallet.address, ...(seqno === 0 ? { init: wallet.init } : {}), body })))
    .endCell();
  return { signedPayload: toBase64(signedMessage.toBoc()), txHash: gramMessageHash(ton, wallet.address, body) };
}

/**
 * TEP-467 normalized external-message hash (hex): src none, import fee 0, no init,
 * body as a reference. Explorers and indexers look a sent message up by this hash.
 */
function gramMessageHash(
  ton: Awaited<ReturnType<typeof loadTon>>,
  to: InstanceType<Awaited<ReturnType<typeof loadTon>>["core"]["Address"]>,
  body: InstanceType<Awaited<ReturnType<typeof loadTon>>["core"]["Cell"]>,
): string {
  const { beginCell, storeMessage } = ton.core;
  const normalized = beginCell()
    .store(
      storeMessage(
        { info: { type: "external-in", src: null, dest: to, importFee: 0n }, init: null, body },
        { forceRef: true },
      ),
    )
    .endCell();
  return normalized.hash().toString("hex");
}

/**
 * Substrate sr25519 key pair for an account — HD (mnemonic + passphrase),
 * 32-byte mini-secret, or 64-byte polkadot.js secret key.
 */
function substratePair(
  ctx: SignContext,
  keyring: Keyring,
): ReturnType<Keyring["addFromPair"]> {
  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  if (pk.length === 64) {
    return keyring.addFromPair(sr25519PairFromSecretKey(pk), {}, "sr25519");
  }
  if (pk.length === 32) {
    return keyring.addFromSeed(pk, {}, "sr25519");
  }
  throw new GrayError({
    code: "invalid_argument",
    message: "Substrate signing requires a 32-byte seed or 64-byte sr25519 secret key",
  });
}

/**
 * Sign a cloud-prepared Substrate transfer (Polkadot / Bittensor).
 * Signs `dataToSign` (ExtrinsicPayload) and returns JSON
 * `{ signature, payload }` for cloud broadcast.
 */
async function signPreparedSubstrate(
  ctx: SignContext,
  ss58Format: number,
): Promise<SignedTx> {
  await ensurePolkadotCrypto();
  const dataToSign = String(ctx.unsigned.dataToSign ?? "").trim();
  const payload = ctx.unsigned.payload as SignerPayloadJSON | undefined;
  if (!dataToSign || !payload || typeof payload !== "object") {
    throw new GrayError({
      code: "invalid_argument",
      message: "Substrate prepared tx missing dataToSign/payload",
    });
  }
  if (payload.address !== ctx.account.address) reject("Substrate payload address is not this account");
  const data = hexToU8a(dataToSign);
  const method = hexToU8a(String(payload.method ?? ""));
  if (method.length < 2 || data.length < method.length || u8aToHex(data.subarray(0, method.length)) !== u8aToHex(method)) {
    reject("Substrate dataToSign does not start with payload.method");
  }
  if (ctx.prepared.kind === "transfer") {
    // balances.transfer*(dest: MultiAddress::Id(AccountId32), value: Compact<u128>)
    let dest: Uint8Array;
    try {
      dest = decodeAddress(ctx.prepared.to);
    } catch {
      return reject("Substrate recipient is not an SS58 address");
    }
    if (method[2] !== 0x00 || u8aToHex(method.subarray(3, 35)) !== u8aToHex(dest)) {
      reject("Substrate call recipient differs from summary");
    }
    const [len, value] = compactFromU8a(method.subarray(35));
    if (35 + len !== method.length) reject("Substrate call has unexpected trailing data");
    if (BigInt(value.toString()) !== toBigIntStrict(ctx.prepared.value, "prepared value")) {
      reject("Substrate amount differs from summary");
    }
  }

  const keyring = new Keyring({ type: "sr25519", ss58Format });
  const pair = substratePair(ctx, keyring);
  if (pair.address !== ctx.account.address) reject("Substrate key does not match account address");
  const signature = pair.sign(data, { withType: true });
  return {
    signedPayload: JSON.stringify({
      signature: u8aToHex(signature),
      payload,
    }),
  };
}

/**
 * Sign a cloud-prepared Cosmos Hub MsgSend.
 * Builds AuthInfo + SignDoc (SIGN_MODE_DIRECT), secp256k1-signs, returns TxRaw JSON.
 */
function signPreparedCosmos(ctx: SignContext): SignedTx {
  const unsigned = ctx.unsigned;
  const bodyBytesB64 = String(unsigned.bodyBytes ?? "").trim();
  const cosmosChainId = String(unsigned.cosmosChainId ?? "cosmoshub-4");
  const accountNumber = requireDecimalString(unsigned.accountNumber, "Cosmos accountNumber");
  const sequence = requireDecimalString(unsigned.sequence ?? "0", "Cosmos sequence");
  const feeAmount = requireDecimalString(unsigned.feeAmount ?? "5000", "Cosmos feeAmount");
  const gas = requireDecimalString(unsigned.gas ?? "200000", "Cosmos gas");
  const denom = String(unsigned.denom ?? "uatom");

  if (!bodyBytesB64) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Cosmos prepared tx missing bodyBytes",
    });
  }

  const bodyBytes = fromBase64(bodyBytesB64);
  const body = TxBody.decode(bodyBytes);
  if (body.messages.length !== 1) reject("Cosmos tx must contain exactly one message");
  const any = body.messages[0]!;
  if (ctx.prepared.kind === "transfer" || any.typeUrl === "/cosmos.bank.v1beta1.MsgSend") {
    if (any.typeUrl !== "/cosmos.bank.v1beta1.MsgSend") reject("Cosmos transfer is not MsgSend");
    const msg = MsgSend.decode(any.value);
    if (msg.fromAddress !== ctx.account.address) reject("Cosmos MsgSend sender is not this account");
    if (ctx.prepared.kind === "transfer") {
      if (msg.toAddress !== ctx.prepared.to) reject("Cosmos recipient differs from summary");
      if (msg.amount.length !== 1 || msg.amount[0]!.denom !== denom) {
        reject("Cosmos MsgSend amount denom differs");
      }
      if (
        toBigIntStrict(msg.amount[0]!.amount, "MsgSend amount") !==
        toBigIntStrict(ctx.prepared.value, "prepared value")
      ) {
        reject("Cosmos amount differs from summary");
      }
    }
  } else {
    reject(`Cosmos message ${any.typeUrl} is not verifiable`);
  }

  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  if (pk.length !== 32) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Cosmos signing requires a 32-byte secp256k1 private key",
    });
  }

  const compressed = secp256k1.getPublicKey(pk, true);
  const authInfoBytes = AuthInfo.encode(
    AuthInfo.fromPartial({
      signerInfos: [
        {
          publicKey: {
            typeUrl: "/cosmos.crypto.secp256k1.PubKey",
            value: Secp256k1PubKey.encode(Secp256k1PubKey.fromPartial({ key: compressed })).finish(),
          },
          modeInfo: { single: { mode: SignMode.SIGN_MODE_DIRECT } },
          sequence: BigInt(sequence),
        },
      ],
      fee: { amount: [{ denom, amount: feeAmount }], gasLimit: BigInt(gas) },
    }),
  ).finish();
  const signBytes = SignDoc.encode(
    SignDoc.fromPartial({
      bodyBytes,
      authInfoBytes,
      chainId: cosmosChainId,
      accountNumber: BigInt(accountNumber),
    }),
  ).finish();
  const hash = sha256(signBytes);
  const sig = secp256k1.sign(hash, pk, { lowS: true });
  const signature = sig.toCompactRawBytes();

  const txRaw = TxRaw.fromPartial({
    bodyBytes,
    authInfoBytes,
    signatures: [signature],
  });
  const txBytes = toBase64(TxRaw.encode(txRaw).finish());

  return {
    signedPayload: JSON.stringify({
      txBytes,
      signature: toBase64(signature),
      bodyBytes: bodyBytesB64,
      authInfoBytes: toBase64(authInfoBytes),
    }),
  };
}

/**
 * Sign a cloud-prepared Algorand transaction: ed25519 over "TX" ‖ msgpack(txn).
 */
function signPreparedAlgorand(ctx: SignContext): SignedTx {
  const unsignedTxnBytes = String(ctx.unsigned.unsignedTxnBytes ?? "").trim();
  if (!unsignedTxnBytes) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Algorand prepared tx missing unsignedTxnBytes",
    });
  }

  const txBytes = fromBase64(unsignedTxnBytes, "Algorand unsignedTxnBytes");
  verifyAlgorandPrepared({ account: ctx.account, prepared: ctx.prepared, txnBytes: txBytes, unsigned: ctx.unsigned });

  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  if (pk.length !== 32) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Algorand signing requires a 32-byte ed25519 private key",
    });
  }

  const sig = ed25519.sign(concatBytes(Uint8Array.of(0x54, 0x58), txBytes), pk);
  return {
    signedPayload: JSON.stringify({
      signedTxnBytes: encodeAlgorandSignedTx(txBytes, sig),
    }),
  };
}

/**
 * Canonical msgpack `SignedTxn` = fixmap(2) { "sig": bin8(64), "txn": <txn map> }.
 * Keys are in canonical (sorted) order; the unsigned bytes already are the
 * msgpack-encoded txn map, so they are embedded verbatim.
 */
function encodeAlgorandSignedTx(txnBytes: Uint8Array, sig: Uint8Array): string {
  return toBase64(
    concatBytes(
      Uint8Array.of(0x82),
      Uint8Array.of(0xa3, 0x73, 0x69, 0x67),
      Uint8Array.of(0xc4, 0x40),
      sig,
      Uint8Array.of(0xa3, 0x74, 0x78, 0x6e),
      txnBytes,
    ),
  );
}

/**
 * Sign a prepared Kaspa transaction using kaspa-wasm32-sdk.
 * Expects `unsigned.unsignedTxJson` (serializeToSafeJSON from prepare).
 */
async function signPreparedKaspa(ctx: SignContext): Promise<SignedTx> {
  const unsignedTxJson = String(ctx.unsigned.unsignedTxJson ?? "").trim();
  if (!unsignedTxJson) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Kaspa prepared tx missing unsignedTxJson",
    });
  }
  verifyKaspaPrepared({ account: ctx.account, prepared: ctx.prepared, unsignedTxJson, unsigned: ctx.unsigned });

  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  if (pk.length !== 32) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Kaspa signing requires a 32-byte secp256k1 private key",
    });
  }

  const kaspa = await loadKaspa();
  const privateKey = new kaspa.PrivateKey(bytesToHex(pk));
  const tx = kaspa.Transaction.deserializeFromSafeJSON(unsignedTxJson);
  const signed = kaspa.signTransaction(tx, [privateKey], false);

  return {
    signedPayload: JSON.stringify({
      signedTxJson: signed.serializeToSafeJSON(),
    }),
  };
}

/**
 * Sign a prepared Filecoin Lotus message (secp256k1).
 * Expects `unsigned.lotusMessage` (Lotus JSON Message).
 * Returns Lotus SignedMessage JSON for MpoolPush.
 */
async function signPreparedFilecoin(ctx: SignContext): Promise<SignedTx> {
  const lotusMessage = ctx.unsigned.lotusMessage as
    | {
        Version?: number;
        To?: string;
        From?: string;
        Nonce?: number;
        Value?: string;
        GasLimit?: number;
        GasFeeCap?: string;
        GasPremium?: string;
        Method?: number;
        Params?: string;
      }
    | undefined;

  if (!lotusMessage?.To || !lotusMessage?.From) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Filecoin prepared tx missing lotusMessage",
    });
  }
  if (lotusMessage.From !== ctx.account.address) reject("Filecoin message sender is not this account");
  if (ctx.prepared.kind === "transfer") {
    if (lotusMessage.To !== ctx.prepared.to) reject("Filecoin recipient differs from summary");
    if (
      toBigIntStrict(lotusMessage.Value ?? "0", "Filecoin value") !==
      toBigIntStrict(ctx.prepared.value, "prepared value")
    ) {
      reject("Filecoin value differs from summary");
    }
    if ((lotusMessage.Method ?? 0) !== 0) reject("Filecoin transfer must use method 0 (Send)");
  }

  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  if (pk.length !== 32) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Filecoin signing requires a 32-byte secp256k1 private key",
    });
  }

  const [{ Message: FilecoinMessage }, { signMessage: filecoinSignMessage }] = await Promise.all([
    import("iso-filecoin/message"),
    import("iso-filecoin/wallet"),
  ]);
  const msg = FilecoinMessage.fromLotus(lotusMessage);
  const lotus = msg.toLotus();
  const signature = filecoinSignMessage(pk, "SECP256K1", {
    version: lotus.Version,
    to: lotus.To,
    from: lotus.From,
    nonce: lotus.Nonce,
    value: lotus.Value,
    gasLimit: lotus.GasLimit,
    gasFeeCap: lotus.GasFeeCap,
    gasPremium: lotus.GasPremium,
    method: lotus.Method,
    params: lotus.Params,
  });

  return {
    signedPayload: JSON.stringify({
      Message: lotus,
      Signature: signature.toLotus(),
    }),
  };
}

/**
 * Sign a prepared VeChain Thor transaction (secp256k1).
 * Expects `unsigned.body` (Thor tx body with clauses).
 * Returns RLP hex for POST /transactions `{ raw }`.
 */
async function signPreparedVechain(ctx: SignContext): Promise<SignedTx> {
  const body = ctx.unsigned.body as
    | {
        chainTag?: number;
        blockRef?: string;
        expiration?: number;
        clauses?: Array<{ to: string | null; value: string; data: string }>;
        gasPriceCoef?: number;
        gas?: number;
        dependsOn?: string | null;
        nonce?: number;
      }
    | undefined;

  if (!body?.clauses?.length || body.blockRef === undefined) {
    throw new GrayError({
      code: "invalid_argument",
      message: "VeChain prepared tx missing body (clauses/blockRef)",
    });
  }
  if (ctx.prepared.kind === "transfer") {
    const [clause, ...rest] = body.clauses;
    if (rest.length) reject("VeChain transfer must have exactly one clause");
    if (!clause || !sameAddress("vechain", clause.to, ctx.prepared.to)) {
      reject("VeChain recipient differs from summary");
    }
    if (
      toBigIntStrict(clause.value, "VeChain value") !==
      toBigIntStrict(ctx.prepared.value, "prepared value")
    ) {
      reject("VeChain value differs from summary");
    }
    if (clause.data && clause.data !== "0x") reject("VeChain transfer carries calldata");
  }

  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  if (pk.length !== 32) {
    throw new GrayError({
      code: "invalid_argument",
      message: "VeChain signing requires a 32-byte secp256k1 private key",
    });
  }

  const { Hex, Transaction: VechainTransaction } = await import("@vechain/sdk-core");
  const tx = VechainTransaction.of({
    chainTag: Number(body.chainTag ?? 0x4a),
    blockRef: String(body.blockRef),
    expiration: Number(body.expiration ?? 32),
    clauses: body.clauses.map((c) => ({
      to: c.to,
      value: c.value,
      data: c.data || "0x",
    })),
    gasPriceCoef: Number(body.gasPriceCoef ?? 0),
    gas: Number(body.gas ?? 21000),
    dependsOn: body.dependsOn ?? null,
    nonce: Number(body.nonce ?? 0),
  });

  const signed = tx.sign(pk);
  return {
    signedPayload: Hex.of(signed.encoded).toString(),
  };
}

/**
 * Sign a prepared Stacks STX transfer (secp256k1).
 * Rebuilds via makeSTXTokenTransfer from fee/nonce/amount/to + private key.
 * Returns hex of fully signed tx for POST /v2/transactions.
 */
async function signPreparedStacks(ctx: SignContext): Promise<SignedTx> {
  const unsigned = ctx.unsigned;
  const to = String(unsigned.to ?? "").trim();
  const amount = requireDecimalString(unsigned.amount ?? unsigned.value ?? "", "Stacks amount");
  const fee = requireDecimalString(unsigned.fee ?? "180", "Stacks fee");
  const nonce = Number(unsigned.nonce ?? 0);

  if (!to || amount === "0") {
    throw new GrayError({
      code: "invalid_argument",
      message: "Stacks prepared tx missing to/amount",
    });
  }
  if (!Number.isSafeInteger(nonce) || nonce < 0) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Stacks prepared tx missing nonce",
    });
  }
  if (to !== ctx.prepared.to) reject("Stacks recipient differs from summary");
  if (BigInt(amount) !== toBigIntStrict(ctx.prepared.value, "prepared value")) {
    reject("Stacks amount differs from summary");
  }

  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  if (pk.length !== 32) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Stacks signing requires a 32-byte secp256k1 private key",
    });
  }

  const { makeSTXTokenTransfer, serializeTransaction } = await import("@stacks/transactions");
  const senderKey = bytesToHex(pk);
  const memo = String(unsigned.memo ?? "").trim() || undefined;
  const tx = await makeSTXTokenTransfer({
    recipient: to,
    amount: BigInt(amount),
    fee: BigInt(fee),
    nonce: BigInt(nonce),
    senderKey,
    network: "mainnet",
    ...(memo ? { memo } : {}),
  });

  return {
    signedPayload: String(serializeTransaction(tx)).replace(/^0x/i, ""),
  };
}

/**
 * Sign a prepared Cardano ADA transfer.
 * Attaches vkey witness to unsigned tx body CBOR from prepare. Every output
 * must pay the summary recipient or this account (change).
 */
async function signPreparedCardano(ctx: SignContext): Promise<SignedTx> {
  const txBodyHex = String(ctx.unsigned.txBodyHex ?? "")
    .trim()
    .replace(/^0x/i, "");
  if (!txBodyHex || !/^[0-9a-fA-F]+$/.test(txBodyHex)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Cardano prepared tx missing txBodyHex",
    });
  }

  const bodyBytes = hexToBytes(txBodyHex);
  const { outputs } = decodeCardanoTxBody(bodyBytes);

  if (ctx.prepared.kind === "transfer") {
    let paid = 0n;
    for (const out of outputs) {
      if (out.address === ctx.prepared.to) {
        if (out.hasAssets) reject("Cardano transfer sends native tokens to the recipient");
        paid += out.coin;
      } else if (out.address !== ctx.account.address) {
        reject("Cardano output pays an address that is neither recipient nor this account");
      }
    }
    if (ctx.prepared.to !== ctx.account.address && paid !== toBigIntStrict(ctx.prepared.value, "prepared value")) {
      reject("Cardano amount to recipient differs from summary");
    }
  }

  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  const key = cardanoKeyFromBytes(pk);
  const accountBytes = decodeCardanoMainnetAddress(ctx.account.address);
  if (bytesToHex(accountBytes.subarray(1, 29)) !== bytesToHex(cardanoKeyHash(key.publicKey))) {
    reject("Cardano key does not match the account payment credential");
  }
  const signature = cardanoSign(pk, cardanoTxHash(bodyBytes));
  return {
    signedPayload: bytesToHex(encodeSignedCardanoTx(bodyBytes, key.publicKey, signature)),
  };
}

/**
 * Sign a prepared XRPL Payment (secp256k1).
 * Uses xrpl Wallet.sign on the prepared payment fields.
 * Returns hex tx_blob for submit.
 */
async function signPreparedXrpl(ctx: SignContext): Promise<SignedTx> {
  const payment = (ctx.unsigned.payment ?? ctx.unsigned) as {
    TransactionType?: string;
    Account?: string;
    Destination?: string;
    Amount?: string;
    Fee?: string;
    Sequence?: number;
    LastLedgerSequence?: number;
    Flags?: number;
    DestinationTag?: number;
  };

  if (
    !payment.Account ||
    !payment.Destination ||
    !payment.Amount ||
    payment.Sequence === undefined
  ) {
    throw new GrayError({
      code: "invalid_argument",
      message: "XRPL prepared tx missing payment fields",
    });
  }
  if (payment.Account !== ctx.account.address) reject("XRPL Account is not this account");
  if (payment.TransactionType !== undefined && payment.TransactionType !== "Payment") {
    reject("XRPL transaction is not a Payment");
  }
  if (ctx.prepared.kind === "transfer") {
    if (payment.Destination !== ctx.prepared.to) reject("XRPL destination differs from summary");
    if (
      typeof payment.Amount !== "string" ||
      toBigIntStrict(payment.Amount, "XRPL Amount") !==
        toBigIntStrict(ctx.prepared.value, "prepared value")
    ) {
      reject("XRPL amount differs from summary");
    }
  }

  const pk = resolvePrivateKey(ctx.vault, ctx.account);
  if (pk.length !== 32) {
    throw new GrayError({
      code: "invalid_argument",
      message: "XRPL signing requires a 32-byte secp256k1 private key",
    });
  }

  const pubHex = bytesToHex(secp256k1.getPublicKey(pk, true)).toUpperCase();
  const privHex = bytesToHex(pk).toUpperCase();
  const { Wallet } = await import("xrpl");
  const wallet = new Wallet(pubHex, privHex);

  const tx: Record<string, unknown> = {
    TransactionType: "Payment",
    Account: payment.Account,
    Destination: payment.Destination,
    Amount: String(payment.Amount),
    Fee: requireDecimalString(payment.Fee ?? "12", "XRPL Fee"),
    Sequence: Number(payment.Sequence),
  };
  if (payment.LastLedgerSequence !== undefined) {
    tx.LastLedgerSequence = Number(payment.LastLedgerSequence);
  }
  if (payment.Flags !== undefined) {
    tx.Flags = Number(payment.Flags);
  }
  if (payment.DestinationTag !== undefined) {
    tx.DestinationTag = Number(payment.DestinationTag);
  }

  const signed = wallet.sign(tx as Parameters<XrplWallet["sign"]>[0]);
  return {
    signedPayload: signed.tx_blob,
  };
}
