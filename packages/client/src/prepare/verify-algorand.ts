import { base32 } from "@scure/base";
import { sha512_256 } from "@noble/hashes/sha512";
import { concatBytes } from "../util.js";
import type { WalletAccount } from "../types.js";
import type { PreparedTx } from "./types.js";
import { ByteReader, malformed } from "./decode.js";
import { reject, toBigIntStrict } from "./verify.js";

type MsgpackValue = bigint | string | Uint8Array | boolean | null | MsgpackValue[] | Map<string, MsgpackValue>;

const LABEL = "Algorand transaction";

function uintBE(r: ByteReader, n: number): bigint {
  const b = r.bytes(n);
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
}

function str(r: ByteReader, n: number): string {
  return new TextDecoder("utf-8", { fatal: true }).decode(r.bytes(n));
}

/** The msgpack subset algosdk emits for transactions (maps, strings, bins, uints, arrays). */
function readMsgpack(r: ByteReader, depth = 0): MsgpackValue {
  if (depth > 8) malformed(`${LABEL} (too deep)`);
  const t = r.u8();
  if (t <= 0x7f) return BigInt(t);
  if (t >= 0x80 && t <= 0x8f) return readMap(r, t & 0x0f, depth);
  if (t >= 0x90 && t <= 0x9f) return readArray(r, t & 0x0f, depth);
  if (t >= 0xa0 && t <= 0xbf) return str(r, t & 0x1f);
  switch (t) {
    case 0xc0: return null;
    case 0xc2: return false;
    case 0xc3: return true;
    case 0xc4: return r.bytes(Number(uintBE(r, 1)));
    case 0xc5: return r.bytes(Number(uintBE(r, 2)));
    case 0xcc: return uintBE(r, 1);
    case 0xcd: return uintBE(r, 2);
    case 0xce: return uintBE(r, 4);
    case 0xcf: return uintBE(r, 8);
    case 0xd9: return str(r, Number(uintBE(r, 1)));
    case 0xda: return str(r, Number(uintBE(r, 2)));
    case 0xdc: return readArray(r, Number(uintBE(r, 2)), depth);
    case 0xde: return readMap(r, Number(uintBE(r, 2)), depth);
    default: return malformed(`${LABEL} (msgpack type 0x${t.toString(16)})`);
  }
}

function readMap(r: ByteReader, n: number, depth: number): Map<string, MsgpackValue> {
  const m = new Map<string, MsgpackValue>();
  for (let i = 0; i < n; i++) {
    const k = readMsgpack(r, depth + 1);
    if (typeof k !== "string" || m.has(k)) malformed(`${LABEL} (map key)`);
    m.set(k, readMsgpack(r, depth + 1));
  }
  return m;
}

function readArray(r: ByteReader, n: number, depth: number): MsgpackValue[] {
  const out: MsgpackValue[] = [];
  for (let i = 0; i < n; i++) out.push(readMsgpack(r, depth + 1));
  return out;
}

export function decodeAlgorandTxn(bytes: Uint8Array): Map<string, MsgpackValue> {
  const r = new ByteReader(bytes, LABEL);
  const v = readMsgpack(r);
  r.end();
  if (!(v instanceof Map)) malformed(LABEL);
  return v;
}

/** Algorand address: base32(publicKey ‖ last 4 bytes of sha512/256(publicKey)), unpadded. */
export function algorandAddress(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) reject("Algorand address is not 32 bytes");
  return base32.encode(concatBytes(publicKey, sha512_256(publicKey).slice(-4))).replace(/=+$/, "");
}

/** Fields a plain payment / asset transfer may carry; anything else (close, rekey, group, clawback) is rejected. */
const COMMON = ["fee", "fv", "lv", "gen", "gh", "note", "lx", "snd", "type"];
const ALLOWED: Record<string, ReadonlySet<string>> = {
  pay: new Set([...COMMON, "amt", "rcv"]),
  axfer: new Set([...COMMON, "aamt", "arcv", "xaid"]),
};

function addr(txn: Map<string, MsgpackValue>, key: string): string | undefined {
  const v = txn.get(key);
  if (v === undefined) return undefined;
  if (!(v instanceof Uint8Array)) reject(`Algorand ${key} is not an address`);
  return algorandAddress(v);
}

function uint(txn: Map<string, MsgpackValue>, key: string): bigint {
  const v = txn.get(key) ?? 0n;
  if (typeof v !== "bigint") reject(`Algorand ${key} is not an integer`);
  return v;
}

/**
 * Algorand: a single `pay` (native) or `axfer` (ASA, `token` = asset id) from this account
 * to the summary recipient for exactly `value`, with no close-out, rekey or group, and a fee
 * no higher than the prepared fee.
 */
export function verifyAlgorandPrepared(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  txnBytes: Uint8Array;
  unsigned: Record<string, unknown>;
}): void {
  const { account, prepared, unsigned } = input;
  const txn = decodeAlgorandTxn(input.txnBytes);
  const type = txn.get("type");
  const want = prepared.kind === "transfer" ? "pay" : prepared.kind === "token_transfer" ? "axfer" : undefined;
  if (!want) reject(`Algorand ${prepared.kind} payloads cannot be verified`);
  if (type !== want) reject(`Algorand transaction type ${String(type)} does not match ${prepared.kind}`);
  for (const k of txn.keys()) {
    if (!ALLOWED[want]!.has(k)) reject(`Algorand transaction has unexpected field ${k}`);
  }
  if (addr(txn, "snd") !== account.address) reject("Algorand sender is not this account");
  const native = want === "pay";
  if (addr(txn, native ? "rcv" : "arcv") !== prepared.to) reject("Algorand recipient differs from summary");
  if (uint(txn, native ? "amt" : "aamt") !== toBigIntStrict(prepared.value, "prepared value")) {
    reject("Algorand amount differs from summary");
  }
  if (!native && unsigned.token !== undefined && uint(txn, "xaid") !== toBigIntStrict(unsigned.token, "asset id")) {
    reject("Algorand asset differs from summary");
  }
  if (unsigned.fee !== undefined && uint(txn, "fee") > toBigIntStrict(unsigned.fee, "prepared fee")) {
    reject("Algorand fee exceeds the prepared fee");
  }
}
