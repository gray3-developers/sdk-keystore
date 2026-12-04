import { encodeBase58 } from "ethers";
import { sha256 } from "@noble/hashes/sha256";
import { sha3_256 } from "@noble/hashes/sha3";
import { GrayError, type ChainFamily } from "@gray3/core";
import { bytesToHex, hexToBytes } from "../util.js";
import type { WalletAccount } from "../types.js";
import type { EvmUnsignedTx, PreparedTx, TxIntent } from "./types.js";
import { getEvmChainId } from "./chain-ids.js";
import {
  APTOS_RAW_TX_PREFIX_SALT,
  decodeAptosRawTransaction,
  decodeNearTransaction,
  decodeProto,
  protoBytes,
  protoInt,
} from "./decode.js";

/**
 * Blind-signing protection: before a key touches a cloud-prepared payload, the
 * decoded payload must agree with the account and the PreparedTx summary
 * (`to` / `value`), and — when the caller passes the original intent — with
 * that intent too. Coverage per family is listed in the package README.
 */

export function reject(what: string): never {
  throw new GrayError({
    code: "invalid_argument",
    message: `Prepared transaction rejected: ${what}`,
  });
}

/** Strict integer parse: decimal or 0x-hex string, safe number, or bigint. */
export function toBigIntStrict(value: unknown, field: string): bigint {
  if (typeof value === "bigint") {
    if (value < 0n) reject(`${field} is negative`);
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) reject(`${field} is not a safe integer`);
    return BigInt(value);
  }
  if (typeof value === "string") {
    const s = value.trim();
    if (/^\d+$/.test(s) || /^0x[0-9a-fA-F]+$/.test(s)) return BigInt(s);
  }
  return reject(`${field} is not an integer`);
}

type AddressFamily = ChainFamily | "move";

/** Address equality with per-family normalization (EVM / VeChain checksum-insensitive). */
export function sameAddress(family: AddressFamily, a: unknown, b: unknown): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const x = a.trim();
  const y = b.trim();
  if (!x || !y) return false;
  if (family === "evm" || family === "vechain") {
    return x.toLowerCase() === y.toLowerCase();
  }
  if (family === "aptos" || family === "movement" || family === "sui" || family === "move") {
    return normalizeMoveAddress(x) === normalizeMoveAddress(y);
  }
  if (family === "cosmos" || family === "kaspa" || family === "utxo") {
    return x.toLowerCase() === y.toLowerCase();
  }
  return x === y;
}

function normalizeMoveAddress(a: string): string {
  const h = a.toLowerCase().replace(/^0x/, "");
  return /^[0-9a-f]{1,64}$/.test(h) ? h.padStart(64, "0") : a;
}

/** Families where `prepared.from` uses the same encoding as the stored account address. */
const SUMMARY_SENDER_FAMILIES: ReadonlySet<string> = new Set([
  "evm",
  "solana",
  "tron",
  "near",
  "sui",
  "aptos",
  "movement",
  "stellar",
  "cosmos",
  "filecoin",
  "vechain",
  "stacks",
  "xrpl",
  "algorand",
  "polkadot",
  "bittensor",
]);

/** What the intent says the summary must be (mirrors cloud `intentMeta`). */
function intentSummary(intent: TxIntent): {
  chainId?: string;
  from?: string;
  to?: string;
  value?: string;
} {
  switch (intent.kind) {
    case "transfer":
      return { chainId: intent.chainId, from: intent.from, to: intent.to, value: intent.value };
    case "token_transfer":
      return { chainId: intent.chainId, from: intent.from, to: intent.to, value: intent.amount };
    case "nft_transfer":
      return { chainId: intent.chainId, from: intent.from, to: intent.to, value: "0" };
    case "contract_call":
      return {
        chainId: intent.chainId,
        from: intent.from,
        to: intent.to,
        value: intent.value ?? "0",
      };
    case "from_request": {
      const r = intent.request ?? {};
      return {
        ...(typeof r.chainId === "string" ? { chainId: r.chainId } : {}),
        ...(typeof r.from === "string" ? { from: r.from } : {}),
        ...(typeof r.to === "string" ? { to: r.to } : {}),
        ...(typeof r.value === "string" ? { value: r.value } : {}),
      };
    }
  }
}

/**
 * Checks shared by every family: chain, kind, sender, and (optional) intent
 * consistency with the summary.
 */
export function verifyPreparedSummary(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  family: AddressFamily;
  intent?: TxIntent;
  /** Custom EVM chain id — account row is the shared EVM row. */
  customChain?: boolean;
}): void {
  const { account, prepared, family, intent } = input;
  if (!input.customChain && prepared.chainId !== account.chainId) {
    reject(`chain ${String(prepared.chainId)} does not match account chain ${account.chainId}`);
  }
  if (input.customChain && account.family !== "evm") {
    reject("custom chains are EVM-only");
  }
  if (SUMMARY_SENDER_FAMILIES.has(family) && !sameAddress(family, prepared.from, account.address)) {
    reject("sender (from) is not this account");
  }
  if (!intent) return;

  if (intent.kind !== prepared.kind) {
    reject(`kind ${String(prepared.kind)} does not match intent kind ${intent.kind}`);
  }
  const want = intentSummary(intent);
  if (want.chainId !== undefined && want.chainId !== prepared.chainId) {
    reject("chain does not match intent");
  }
  if (want.from !== undefined && !sameAddress(family, want.from, account.address)) {
    reject("intent sender is not this account");
  }
  if (want.to !== undefined && !sameAddress(family, want.to, prepared.to)) {
    reject("recipient does not match intent");
  }
  if (
    want.value !== undefined &&
    toBigIntStrict(want.value, "intent value") !== toBigIntStrict(prepared.value, "prepared value")
  ) {
    reject("value does not match intent");
  }
}

// ─── EVM ─────────────────────────────────────────────────────────────────────

const ERC20_TRANSFER = "a9059cbb";
const ERC721_TRANSFER_FROM = "23b872dd";

function strip0x(s: string): string {
  return s.replace(/^0x/i, "").toLowerCase();
}

function abiWordAddress(word: string): string {
  if (!/^0{24}[0-9a-f]{40}$/.test(word)) reject("calldata address word is not canonical");
  return "0x" + word.slice(24);
}

/**
 * EVM: chain id (EIP-155), sender, and decoded recipient / value / calldata.
 * @returns numeric chain id to sign with
 */
export function verifyEvmPrepared(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  unsigned: EvmUnsignedTx;
  intent?: TxIntent;
  /** Required for custom chains (from the client's custom-chain registry). */
  expectedEvmChainId?: number;
}): number {
  const { account, prepared, unsigned, intent } = input;
  const raw = unsigned as unknown as Record<string, unknown>;
  const evmChainId = raw.evmChainId;
  if (typeof evmChainId !== "number" || !Number.isSafeInteger(evmChainId) || evmChainId <= 0) {
    reject("EVM payload has no numeric evmChainId (refusing to sign without EIP-155 replay protection)");
  }
  const expected = input.expectedEvmChainId ?? getEvmChainId(account.chainId);
  if (expected === undefined) reject(`no EVM chain id known for ${String(prepared.chainId)}`);
  if (evmChainId !== expected) {
    reject(`evmChainId ${evmChainId} does not match ${String(prepared.chainId)} (${expected})`);
  }
  if (raw.from !== undefined && !sameAddress("evm", raw.from, account.address)) {
    reject("EVM payload sender is not this account");
  }
  if (typeof unsigned.to !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(unsigned.to)) {
    reject("EVM payload `to` must be a 20-byte address (contract creation is not supported)");
  }
  const value = toBigIntStrict(unsigned.value ?? "0", "EVM value");
  const data = strip0x(String(unsigned.data ?? "0x"));
  if (!/^[0-9a-f]*$/.test(data) || data.length % 2 !== 0) reject("EVM calldata is not hex");
  const summaryValue = toBigIntStrict(prepared.value, "prepared value");

  switch (prepared.kind) {
    case "transfer": {
      if (!sameAddress("evm", unsigned.to, prepared.to)) reject("EVM recipient differs from summary");
      if (value !== summaryValue) reject("EVM value differs from summary");
      if (data.length > 0) {
        const want = intent?.kind === "transfer" && intent.data ? strip0x(intent.data) : null;
        if (want !== data) reject("native transfer carries calldata not present in the intent");
      }
      break;
    }
    case "token_transfer": {
      if (value !== 0n) reject("token transfer must not send native value");
      if (data.length !== 8 + 128 || !data.startsWith(ERC20_TRANSFER)) {
        reject("token transfer calldata is not ERC-20 transfer(address,uint256)");
      }
      const recipient = abiWordAddress(data.slice(8, 72));
      const amount = BigInt("0x" + data.slice(72, 136));
      if (!sameAddress("evm", recipient, prepared.to)) reject("ERC-20 recipient differs from summary");
      if (amount !== summaryValue) reject("ERC-20 amount differs from summary");
      if (intent?.kind === "token_transfer" && !sameAddress("evm", unsigned.to, intent.token)) {
        reject("ERC-20 contract differs from intent token");
      }
      break;
    }
    case "nft_transfer": {
      if (value !== 0n) reject("NFT transfer must not send native value");
      if (data.length !== 8 + 192 || !data.startsWith(ERC721_TRANSFER_FROM)) {
        reject("NFT calldata is not ERC-721 transferFrom(address,address,uint256)");
      }
      const from = abiWordAddress(data.slice(8, 72));
      const to = abiWordAddress(data.slice(72, 136));
      const tokenId = BigInt("0x" + data.slice(136, 200));
      if (!sameAddress("evm", from, account.address)) reject("NFT transferFrom owner is not this account");
      if (!sameAddress("evm", to, prepared.to)) reject("NFT recipient differs from summary");
      if (intent?.kind === "nft_transfer") {
        if (!sameAddress("evm", unsigned.to, intent.contract)) reject("NFT contract differs from intent");
        if (tokenId !== toBigIntStrict(intent.tokenId, "intent tokenId")) {
          reject("NFT tokenId differs from intent");
        }
      }
      break;
    }
    case "contract_call":
    case "from_request": {
      if (!sameAddress("evm", unsigned.to, prepared.to)) reject("EVM call target differs from summary");
      if (value !== summaryValue) reject("EVM value differs from summary");
      const wantData =
        intent?.kind === "contract_call"
          ? intent.data
          : intent?.kind === "from_request" && typeof intent.request?.data === "string"
            ? intent.request.data
            : undefined;
      if (wantData !== undefined && strip0x(wantData) !== data) {
        reject("EVM calldata differs from intent");
      }
      break;
    }
    default:
      reject(`unknown kind ${String(prepared.kind)}`);
  }
  return evmChainId;
}

// ─── Tron ────────────────────────────────────────────────────────────────────

/** 21-byte Tron address (0x41 ‖ 20) → base58check `T…`. */
export function tronAddressFromBytes(bytes: Uint8Array): string {
  if (bytes.length !== 21 || bytes[0] !== 0x41) reject("Tron address bytes");
  const check = sha256(sha256(bytes)).slice(0, 4);
  const full = new Uint8Array(25);
  full.set(bytes);
  full.set(check, 21);
  return encodeBase58(full);
}

const TRON_TRANSFER_CONTRACT = 1n;
const TRON_TRIGGER_SMART_CONTRACT = 31n;

/**
 * Tron: `txID` must equal `sha256(raw_data)`; the single contract's owner must be
 * this account; transfer / TRC-20 recipient + amount must match the summary.
 * @returns the 32-byte digest to sign (= txID)
 */
export function verifyTronPrepared(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  rawDataHex: string;
  transaction: Record<string, unknown>;
  unsigned: Record<string, unknown>;
  intent?: TxIntent;
}): Uint8Array {
  const { account, prepared, intent } = input;
  const raw = hexToBytes(input.rawDataHex);
  const digest = sha256(raw);
  const txID = String(input.transaction.txID ?? "").toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(txID)) reject("Tron transaction has no txID");
  if (txID !== bytesToHex(digest)) reject("Tron txID does not equal sha256(raw_data_hex)");
  const txRawHex = input.transaction.raw_data_hex;
  if (typeof txRawHex === "string" && strip0x(txRawHex) !== strip0x(input.rawDataHex)) {
    reject("Tron rawDataHex differs from transaction.raw_data_hex");
  }

  const rawFields = decodeProto(raw);
  const contracts = rawFields.filter((f) => f.field === 11 && f.wire === 2);
  if (contracts.length !== 1) reject("Tron transaction must contain exactly one contract");
  const contract = decodeProto(contracts[0]!.bytes!);
  const type = protoInt(contract, 1) ?? 0n;
  const anyParam = protoBytes(contract, 2);
  if (!anyParam) reject("Tron contract has no parameter");
  const value = protoBytes(decodeProto(anyParam), 2);
  if (!value) reject("Tron contract parameter has no value");
  const params = decodeProto(value);
  const owner = protoBytes(params, 1);
  if (!owner || tronAddressFromBytes(owner) !== account.address) {
    reject("Tron contract owner is not this account");
  }
  const summaryValue = toBigIntStrict(prepared.value, "prepared value");

  if (prepared.kind === "transfer") {
    if (type !== TRON_TRANSFER_CONTRACT) reject("Tron transfer is not a TransferContract");
    const to = protoBytes(params, 2);
    if (!to || tronAddressFromBytes(to) !== prepared.to) reject("Tron recipient differs from summary");
    if ((protoInt(params, 3) ?? 0n) !== summaryValue) reject("Tron amount differs from summary");
  } else if (prepared.kind === "token_transfer") {
    if (type !== TRON_TRIGGER_SMART_CONTRACT) reject("TRC-20 transfer is not a TriggerSmartContract");
    const contractAddr = protoBytes(params, 2);
    if (!contractAddr) reject("TRC-20 contract address missing");
    const tokenAddr = tronAddressFromBytes(contractAddr);
    const wantToken =
      intent?.kind === "token_transfer"
        ? intent.token
        : typeof input.unsigned.token === "string"
          ? input.unsigned.token
          : undefined;
    if (wantToken !== undefined && tokenAddr !== wantToken) reject("TRC-20 contract differs from token");
    if ((protoInt(params, 3) ?? 0n) !== 0n) reject("TRC-20 transfer must not send TRX");
    const data = bytesToHex(protoBytes(params, 4) ?? new Uint8Array());
    if (data.length !== 8 + 128 || !data.startsWith(ERC20_TRANSFER)) {
      reject("TRC-20 calldata is not transfer(address,uint256)");
    }
    const word = data.slice(8, 72);
    if (!/^0{24}[0-9a-f]{40}$/.test(word)) reject("TRC-20 recipient word is not canonical");
    const recipient = tronAddressFromBytes(hexToBytes("41" + word.slice(24)));
    if (recipient !== prepared.to) reject("TRC-20 recipient differs from summary");
    if (BigInt("0x" + data.slice(72, 136)) !== summaryValue) reject("TRC-20 amount differs from summary");
  }
  return digest;
}

// ─── NEAR ────────────────────────────────────────────────────────────────────

export function verifyNearPrepared(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  txBytes: Uint8Array;
  publicKey: Uint8Array;
}): void {
  const { account, prepared } = input;
  const tx = decodeNearTransaction(input.txBytes);
  if (tx.signerId !== account.address) reject("NEAR signer is not this account");
  if (tx.publicKeyType !== 0 || bytesToHex(tx.publicKey) !== bytesToHex(input.publicKey)) {
    reject("NEAR transaction public key is not this account's key");
  }
  if (tx.actions.some((a) => a.kind === "other")) reject("NEAR transaction has unsupported actions");
  const summaryValue = toBigIntStrict(prepared.value, "prepared value");
  if (prepared.kind === "transfer") {
    if (tx.receiverId !== prepared.to) reject("NEAR receiver differs from summary");
    if (tx.actions.length !== 1 || tx.actions[0]!.kind !== "transfer") {
      reject("NEAR transfer must contain exactly one Transfer action");
    }
    if (tx.actions[0]!.deposit !== summaryValue) reject("NEAR deposit differs from summary");
    return;
  }
  if (prepared.kind === "token_transfer") {
    const calls = tx.actions.filter((a) => a.kind === "function_call");
    if (calls.length !== tx.actions.length) reject("NEAR token transfer has non-call actions");
    const transfers = calls.filter((a) => a.methodName === "ft_transfer");
    if (transfers.length !== 1) reject("NEAR token transfer must contain one ft_transfer");
    if (calls.some((a) => a.methodName !== "ft_transfer" && a.methodName !== "storage_deposit")) {
      reject("NEAR token transfer calls an unexpected method");
    }
    let args: { receiver_id?: unknown; amount?: unknown };
    try {
      args = JSON.parse(new TextDecoder().decode(transfers[0]!.args)) as typeof args;
    } catch {
      return reject("NEAR ft_transfer args are not JSON");
    }
    if (args.receiver_id !== prepared.to) reject("NEAR ft_transfer receiver differs from summary");
    if (toBigIntStrict(args.amount, "ft_transfer amount") !== summaryValue) {
      reject("NEAR ft_transfer amount differs from summary");
    }
  }
}

// ─── Aptos / Movement ────────────────────────────────────────────────────────

const APTOS_TRANSFER_FUNCTIONS = new Set([
  "0x1::aptos_account::transfer",
  "0x1::aptos_account::transfer_coins",
  "0x1::coin::transfer",
]);

export function verifyAptosSigningMessage(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  signingMessage: Uint8Array;
  intent?: TxIntent;
  unsigned: Record<string, unknown>;
}): void {
  const { account, prepared, intent } = input;
  const prefix = sha3_256(new TextEncoder().encode(APTOS_RAW_TX_PREFIX_SALT));
  const msg = input.signingMessage;
  if (msg.length < 32 || bytesToHex(msg.subarray(0, 32)) !== bytesToHex(prefix)) {
    reject("Aptos signing message is not a RawTransaction (unexpected domain prefix)");
  }
  const rawTx = decodeAptosRawTransaction(msg.subarray(32));
  if (!sameAddress("aptos", "0x" + bytesToHex(rawTx.sender), account.address)) {
    reject("Aptos sender is not this account");
  }
  if (prepared.kind !== "transfer" && prepared.kind !== "token_transfer") return;
  const ef = rawTx.entryFunction;
  if (!ef) reject("Aptos transfer payload is not an entry function");
  const moduleAddr = "0x" + bytesToHex(ef.moduleAddress).replace(/^0+(?=.)/, "");
  const fn = `${moduleAddr}::${ef.moduleName}::${ef.functionName}`;
  if (!APTOS_TRANSFER_FUNCTIONS.has(fn)) reject(`Aptos function ${fn} is not a transfer`);
  if (ef.args.length !== 2 || ef.args[0]!.length !== 32 || ef.args[1]!.length !== 8) {
    reject("Aptos transfer arguments are not (address, u64)");
  }
  if (!sameAddress("aptos", "0x" + bytesToHex(ef.args[0]!), prepared.to)) {
    reject("Aptos recipient differs from summary");
  }
  let amount = 0n;
  for (let i = 7; i >= 0; i--) amount = (amount << 8n) | BigInt(ef.args[1]![i]!);
  if (amount !== toBigIntStrict(prepared.value, "prepared value")) {
    reject("Aptos amount differs from summary");
  }
  if (prepared.kind === "transfer") {
    if (fn !== "0x1::aptos_account::transfer" || ef.typeArgs.length !== 0) {
      reject("Aptos native transfer must call 0x1::aptos_account::transfer");
    }
  } else {
    const wantToken =
      intent?.kind === "token_transfer"
        ? intent.token
        : typeof input.unsigned.token === "string"
          ? input.unsigned.token
          : undefined;
    if (ef.typeArgs.length !== 1) reject("Aptos coin transfer must have one type argument");
    if (wantToken !== undefined && normalizeTypeTag(ef.typeArgs[0]!) !== normalizeTypeTag(wantToken)) {
      reject("Aptos coin type differs from token");
    }
  }
}

function normalizeTypeTag(t: string): string {
  return t
    .replace(/\s+/g, "")
    .replace(/0x0*([0-9a-fA-F]+)/g, (_m, h: string) => `0x${h.toLowerCase()}`);
}