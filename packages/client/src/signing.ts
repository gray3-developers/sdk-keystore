import { Wallet, SigningKey, encodeBase58 } from "ethers";
import { ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { keccak_256 } from "@noble/hashes/sha3";
import { blake2b } from "@noble/hashes/blake2b";
import {
  GrayError,
  getChain,
  requireChain,
  type ChainFamily,
  type GrayChainId,
} from "@gray3/core";
import { bytesToHex, concatBytes as concat, toBase64 } from "./util.js";
import type { WalletAccount } from "./types.js";
import type { KeyVault } from "./vault.js";
import { resolvePrivateKey } from "./keys.js";
import { secureRandomBytes } from "./platform/globals.js";
import { loadKaspa } from "./platform/loaders.js";

/** Extra inputs some message standards need. */
export type SignMessageOptions = {
  /** NEAR NEP-413: dApp / recipient identifier (required for NEAR). */
  recipient?: string;
  /** NEAR NEP-413: 32-byte nonce (random when omitted; returned in the result). */
  nonce?: Uint8Array;
  /** NEAR NEP-413 optional callback URL. */
  callbackUrl?: string;
  /** Cosmos ADR-036: chain id in the sign doc (default `""` per ADR-036). */
  cosmosChainId?: string;
};

export type SignMessageResult = {
  signature: string;
  address: string;
  /** Standard used (`eip191`, `tip191`, `adr036`, `bip137`, `nep413`, …). */
  standard: MessageSignStandard;
  /** Public key (encoding per standard) when verifiers need it. */
  publicKey?: string;
  /** NEP-413 nonce (base64) actually signed. */
  nonce?: string;
};

export type MessageSignStandard =
  | "eip191"
  | "tip191"
  | "adr036"
  | "bip137"
  | "nep413"
  | "algorand-mx"
  | "sui-personal-message"
  | "solana-raw"
  | "sep53"
  | "kaspa";

/** Families with a supported, interoperable message-signing standard. */
const MESSAGE_SIGN_FAMILIES: ReadonlySet<ChainFamily> = new Set<ChainFamily>([
  "evm",
  "tron",
  "cosmos",
  "near",
  "algorand",
  "sui",
  "solana",
  "stellar",
  "kaspa",
]);

/** UTXO chains with a Bitcoin-Core-style signed-message magic. */
const BTC_MESSAGE_MAGIC: Partial<Record<string, string>> = {
  bitcoin: "Bitcoin Signed Message:\n",
  bitcoincash: "Bitcoin Signed Message:\n",
  litecoin: "Litecoin Signed Message:\n",
  dogecoin: "Dogecoin Signed Message:\n",
  dash: "DarkCoin Signed Message:\n",
};

/** True when {@link signMessage} implements a standard for this chain. */
export function chainSupportsMessageSign(chainId: GrayChainId): boolean {
  const chain = getChain(chainId);
  if (!chain) return false;
  if (chain.family === "utxo") return BTC_MESSAGE_MAGIC[chainId] !== undefined;
  return MESSAGE_SIGN_FAMILIES.has(chain.family);
}

function unsupported(chainId: string, family: string): never {
  throw new GrayError({
    code: "unsupported_capability",
    message: `signMessage is not supported on ${chainId} (${family}): no interoperable message-signing standard is implemented`,
  });
}

/** Bitcoin CompactSize length prefix. */
function varint(n: number): Uint8Array {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  return Uint8Array.of(0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff);
}

/**
 * Amino JSON as signed by cosmjs `serializeSignDoc`: keys sorted recursively,
 * no whitespace, `&`, `<`, `>` escaped as `\u0026`, `\u003c`, `\u003e`.
 */
function sortedJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(sortedJson).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const o = value as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort()
      .filter((k) => o[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${sortedJson(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

/** @internal ADR-036 `sign/MsgSignData` sign bytes (amino JSON, account 0, sequence 0, zero fee). */
export function adr036SignBytes(input: { signer: string; data: Uint8Array; chainId: string }): Uint8Array {
  const doc = {
    chain_id: input.chainId,
    account_number: "0",
    sequence: "0",
    fee: { gas: "0", amount: [] },
    msgs: [{ type: "sign/MsgSignData", value: { signer: input.signer, data: toBase64(input.data) } }],
    memo: "",
  };
  const json = sortedJson(doc)
    .replace(/&/g, "\\u0026")
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e");
  return new TextEncoder().encode(json);
}

/** @internal Bitcoin-style signed-message digest (dSHA256 of magic ‖ message). */
export function bitcoinMessageDigest(magic: string, message: string): Uint8Array {
  const m = new TextEncoder().encode(magic);
  const b = new TextEncoder().encode(message);
  return sha256(sha256(concat(varint(m.length), m, varint(b.length), b)));
}

/** BIP-137 header base for the account's address type (compressed keys). */
function bip137HeaderBase(chainId: string, address: string): number {
  const a = address.toLowerCase();
  if (chainId === "bitcoin") {
    if (a.startsWith("bc1p")) {
      throw new GrayError({
        code: "unsupported_capability",
        message: "signMessage for Taproot (bc1p) addresses requires BIP-322 (not implemented)",
      });
    }
    if (a.startsWith("bc1q")) return 39;
    if (address.startsWith("3")) return 35;
    return 31;
  }
  if (chainId === "litecoin") {
    if (a.startsWith("ltc1q")) return 39;
    if (address.startsWith("M")) return 35;
    return 31;
  }
  return 31;
}

/** @internal TIP-191 digest: keccak256("\x19TRON Signed Message:\n" + len + message). */
export function tronMessageDigest(message: string): Uint8Array {
  const body = new TextEncoder().encode(message);
  const prefix = new TextEncoder().encode(`\x19TRON Signed Message:\n${body.length}`);
  return keccak_256(concat(prefix, body));
}

/** @internal NEP-413 tag 2^31 + 413, little-endian u32. */
export const NEP413_TAG = 2 ** 31 + 413;

function borshString(s: string): Uint8Array {
  const b = new TextEncoder().encode(s);
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, b.length, true);
  return concat(len, b);
}

/** @internal NEP-413 payload hash: sha256(tag ‖ borsh(payload)). */
export function nep413Digest(input: {
  message: string;
  nonce: Uint8Array;
  recipient: string;
  callbackUrl?: string;
}): Uint8Array {
  const tag = new Uint8Array(4);
  new DataView(tag.buffer).setUint32(0, NEP413_TAG, true);
  const callback =
    input.callbackUrl !== undefined
      ? concat(Uint8Array.of(1), borshString(input.callbackUrl))
      : Uint8Array.of(0);
  return sha256(
    concat(tag, borshString(input.message), input.nonce, borshString(input.recipient), callback),
  );
}

function uleb128(n: number): Uint8Array {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return Uint8Array.from(out);
}

/** @internal Sui personal message digest: blake2b-256([3,0,0] ‖ bcs(vector<u8>)). */
export function suiPersonalMessageDigest(message: Uint8Array): Uint8Array {
  return blake2b(concat(Uint8Array.of(3, 0, 0), uleb128(message.length), message), {
    dkLen: 32,
  });
}

/**
 * Sign a message with the account key using the chain's message standard:
 *
 * - EVM — EIP-191 `personal_sign`
 * - Tron — TIP-191 (`\x19TRON Signed Message:\n`)
 * - Cosmos — ADR-036 amino `sign/MsgSignData` (base64 signature + pubkey)
 * - Bitcoin / Litecoin / Dogecoin / Dash / Bitcoin Cash — legacy signed message
 *   (BIP-137 header, base64). Taproot is rejected.
 * - NEAR — NEP-413 (`recipient` required; nonce returned)
 * - Algorand — `"MX"` prefix (base64)
 * - Sui — personal message intent (serialized `flag ‖ sig ‖ pubkey`, base64)
 * - Solana — raw ed25519 over the UTF-8 bytes (Phantom `signMessage`)
 * - Stellar — SEP-53 (base64)
 * - Kaspa — kaspa-wasm `signMessage` (Schnorr, hex)
 *
 * Every other chain throws `unsupported_capability` (see {@link chainSupportsMessageSign}).
 */
export async function signMessage(input: {
  vault: KeyVault;
  account: WalletAccount;
  message: string;
  options?: SignMessageOptions;
}): Promise<SignMessageResult> {
  const { account, message } = input;
  const opts = input.options ?? {};
  const chain = requireChain(account.chainId);
  if (!chainSupportsMessageSign(account.chainId)) unsupported(account.chainId, chain.family);
  const pk = resolvePrivateKey(input.vault, account);
  const address = account.address;
  const utf8 = new TextEncoder().encode(message);

  switch (chain.family) {
    case "evm": {
      const wallet = new Wallet("0x" + bytesToHex(pk));
      return { signature: await wallet.signMessage(message), address, standard: "eip191" };
    }
    case "tron": {
      const sig = new SigningKey("0x" + bytesToHex(pk)).sign(tronMessageDigest(message));
      return { signature: sig.serialized, address, standard: "tip191" };
    }
    case "cosmos": {
      const pub = secp256k1.getPublicKey(pk, true);
      const signBytes = adr036SignBytes({ signer: address, data: utf8, chainId: opts.cosmosChainId ?? "" });
      const sig = secp256k1.sign(sha256(signBytes), pk, { lowS: true });
      return {
        signature: toBase64(sig.toCompactRawBytes()),
        address,
        standard: "adr036",
        publicKey: toBase64(pub),
      };
    }
    case "utxo": {
      const magic = BTC_MESSAGE_MAGIC[account.chainId]!;
      const header = bip137HeaderBase(account.chainId, address);
      const sig = secp256k1.sign(bitcoinMessageDigest(magic, message), pk, { lowS: true });
      const out = concat(Uint8Array.of(header + (sig.recovery ?? 0)), sig.toCompactRawBytes());
      return { signature: toBase64(out), address, standard: "bip137" };
    }
    case "near": {
      const recipient = opts.recipient?.trim();
      if (!recipient) {
        throw new GrayError({
          code: "invalid_argument",
          message: "NEAR signMessage (NEP-413) requires options.recipient",
        });
      }
      const nonce = opts.nonce ?? secureRandomBytes(32);
      if (nonce.length !== 32) {
        throw new GrayError({
          code: "invalid_argument",
          message: "NEP-413 nonce must be 32 bytes",
        });
      }
      const digest = nep413Digest({
        message,
        nonce,
        recipient,
        ...(opts.callbackUrl !== undefined ? { callbackUrl: opts.callbackUrl } : {}),
      });
      const sig = ed25519.sign(digest, pk);
      return {
        signature: toBase64(sig),
        address,
        standard: "nep413",
        publicKey: "ed25519:" + encodeBase58(ed25519.getPublicKey(pk)),
        nonce: toBase64(nonce),
      };
    }
    case "algorand": {
      const sig = ed25519.sign(concat(new TextEncoder().encode("MX"), utf8), pk);
      return { signature: toBase64(sig), address, standard: "algorand-mx" };
    }
    case "sui": {
      const sig = ed25519.sign(suiPersonalMessageDigest(utf8), pk);
      const serialized = concat(Uint8Array.of(0x00), sig, ed25519.getPublicKey(pk));
      return {
        signature: toBase64(serialized),
        address,
        standard: "sui-personal-message",
      };
    }
    case "solana": {
      const sig = ed25519.sign(utf8, pk.slice(0, 32));
      return { signature: "0x" + bytesToHex(sig), address, standard: "solana-raw" };
    }
    case "stellar": {
      const digest = sha256(concat(new TextEncoder().encode("Stellar Signed Message:\n"), utf8));
      const sig = ed25519.sign(digest, pk);
      return { signature: toBase64(sig), address, standard: "sep53" };
    }
    case "kaspa": {
      const kaspa = await loadKaspa();
      return {
        signature: kaspa.signMessage({ message, privateKey: bytesToHex(pk) }),
        address,
        standard: "kaspa",
      };
    }
    default:
      return unsupported(account.chainId, chain.family);
  }
}

export async function signEvmTransaction(input: {
  vault: KeyVault;
  account: WalletAccount;
  tx: {
    to: string;
    value: string;
    data?: string;
    chainId: number;
    nonce: number;
    gasLimit: string;
    maxFeePerGas?: string;
    maxPriorityFeePerGas?: string;
    gasPrice?: string;
  };
}): Promise<{ raw: string }> {
  const chain = requireChain(input.account.chainId);
  if (chain.family !== "evm") {
    throw new GrayError({
      code: "unsupported_capability",
      message: "signEvmTransaction is EVM-only",
    });
  }
  if (!Number.isSafeInteger(input.tx.chainId) || input.tx.chainId <= 0) {
    throw new GrayError({
      code: "invalid_argument",
      message: "signEvmTransaction requires a positive integer chainId (EIP-155)",
    });
  }
  const pk = resolvePrivateKey(input.vault, input.account);
  const wallet = new Wallet("0x" + bytesToHex(pk));
  const tx: Parameters<Wallet["signTransaction"]>[0] = {
    to: input.tx.to,
    value: BigInt(input.tx.value),
    data: input.tx.data || "0x",
    chainId: input.tx.chainId,
    nonce: input.tx.nonce,
    gasLimit: BigInt(input.tx.gasLimit),
    type: input.tx.maxFeePerGas ? 2 : 0,
  };
  if (input.tx.maxFeePerGas) tx.maxFeePerGas = BigInt(input.tx.maxFeePerGas);
  if (input.tx.maxPriorityFeePerGas) {
    tx.maxPriorityFeePerGas = BigInt(input.tx.maxPriorityFeePerGas);
  }
  if (input.tx.gasPrice) tx.gasPrice = BigInt(input.tx.gasPrice);
  const raw = await wallet.signTransaction(tx);
  return { raw };
}

/**
 * Families {@link signPreparedTransaction} can sign locally from a cloud
 * prepare. Monero (view-key wallet flow) and UTXO (PSBT) are excluded.
 */
const LOCAL_SIGN_FAMILIES: ReadonlySet<ChainFamily> = new Set<ChainFamily>([
  "evm",
  "solana",
  "tron",
  "sui",
  "aptos",
  "movement",
  "near",
  "stellar",
  "hedera",
  "gram",
  "polkadot",
  "bittensor",
  "cosmos",
  "algorand",
  "kaspa",
  "filecoin",
  "vechain",
  "stacks",
  "cardano",
  "xrpl",
]);

/** True when cloud-prepared transactions for this chain can be signed locally. */
export function chainSupportsLocalSign(chainId: GrayChainId): boolean {
  const chain = getChain(chainId);
  return chain !== undefined && LOCAL_SIGN_FAMILIES.has(chain.family);
}
