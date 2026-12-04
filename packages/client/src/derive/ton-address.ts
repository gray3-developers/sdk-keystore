import { sha256 } from "@noble/hashes/sha256";
import { base64, base64urlnopad } from "@scure/base";
import { GrayError } from "@gray3/core";
import { bytesToHex, concatBytes, hexToBytes } from "../util.js";

/**
 * TON wallet addresses without @ton/core: address = workchain : repr-hash of
 * the wallet StateInit cell (TON whitepaper §3.1, ordinary cells, level 0).
 */

type CellRef = { hash: Uint8Array; depth: number };

class BitWriter {
  private bytes: number[] = [];
  bitLength = 0;

  bit(v: boolean | 0 | 1): this {
    const i = this.bitLength >> 3;
    if (this.bytes.length <= i) this.bytes.push(0);
    if (v) this.bytes[i]! |= 0x80 >> (this.bitLength & 7);
    this.bitLength++;
    return this;
  }

  uint(value: number | bigint, bits: number): this {
    const v = BigInt(value);
    if (v < 0n || v >= 1n << BigInt(bits)) {
      throw new GrayError({ code: "invalid_argument", message: `TON cell: ${v} does not fit uint${bits}` });
    }
    for (let i = bits - 1; i >= 0; i--) this.bit(((v >> BigInt(i)) & 1n) === 1n);
    return this;
  }

  buffer(b: Uint8Array): this {
    for (const byte of b) this.uint(byte, 8);
    return this;
  }

  /** Data bytes with the completion tag (`1` then zeros) when not byte aligned. */
  padded(): Uint8Array {
    const out = Uint8Array.from(this.bytes);
    if (this.bitLength % 8 !== 0) out[this.bitLength >> 3]! |= 0x80 >> (this.bitLength & 7);
    return out;
  }
}

function cell(w: BitWriter, refs: CellRef[] = []): CellRef {
  const d1 = refs.length;
  const d2 = Math.floor(w.bitLength / 8) + Math.ceil(w.bitLength / 8);
  const depths = refs.flatMap((r) => [(r.depth >> 8) & 0xff, r.depth & 0xff]);
  const repr = concatBytes(
    Uint8Array.of(d1, d2),
    w.padded(),
    Uint8Array.from(depths),
    ...refs.map((r) => r.hash),
  );
  const depth = refs.length ? Math.max(...refs.map((r) => r.depth)) + 1 : 0;
  return { hash: sha256(repr), depth };
}

/** Wallet code cells (hash + depth are all a StateInit needs). Checked against @ton/ton in tests. */
const WALLET_CODE: Record<"v4r2" | "w5", CellRef> = {
  v4r2: {
    hash: hexToBytes("feb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0"),
    depth: 7,
  },
  w5: {
    hash: hexToBytes("20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f"),
    depth: 6,
  },
};

/** Default subwallet id for V4R2 on workchain 0 (698983191 + workchain). */
const V4_WALLET_ID = 698983191;
/** V5R1 wallet id: networkGlobalId(-239) XOR client context (workchain 0, version 0, subwallet 0). */
const W5_MAINNET_WALLET_ID = (-239 ^ 0x8000_0000) >>> 0;

function walletDataCell(version: "v4r2" | "w5", publicKey: Uint8Array): CellRef {
  if (publicKey.length !== 32) {
    throw new GrayError({ code: "invalid_argument", message: "TON public key must be 32 bytes" });
  }
  const w = new BitWriter();
  if (version === "v4r2") {
    w.uint(0, 32).uint(V4_WALLET_ID, 32).buffer(publicKey).bit(0);
  } else {
    w.bit(1).uint(0, 32).uint(W5_MAINNET_WALLET_ID, 32).buffer(publicKey).bit(0);
  }
  return cell(w);
}

/** Workchain-0 account id (StateInit hash) of a wallet contract. */
export function tonWalletAccountId(version: "v4r2" | "w5", publicKey: Uint8Array): Uint8Array {
  // StateInit: split_depth none, special none, code ^Cell, data ^Cell, library empty.
  const init = new BitWriter().bit(0).bit(0).bit(1).bit(1).bit(0);
  return cell(init, [WALLET_CODE[version], walletDataCell(version, publicKey)]).hash;
}

function crc16(data: Uint8Array): number {
  let crc = 0;
  for (const byte of data) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

export type TonAddress = {
  workchain: number;
  hash: Uint8Array;
  bounceable: boolean;
  testOnly: boolean;
};

/** User-friendly url-safe address (EQ… bounceable / UQ… non-bounceable). */
export function formatTonAddress(
  a: Pick<TonAddress, "workchain" | "hash"> & { bounceable: boolean; testOnly?: boolean },
): string {
  const tag = (a.bounceable ? 0x11 : 0x51) | (a.testOnly ? 0x80 : 0);
  const body = concatBytes(Uint8Array.of(tag, a.workchain & 0xff), a.hash);
  const crc = crc16(body);
  return base64urlnopad.encode(concatBytes(body, Uint8Array.of(crc >> 8, crc & 0xff)));
}

/**
 * Parse raw (`wc:hex`) or user-friendly (base64 / base64url, CRC16-checked)
 * TON addresses. Throws `invalid_argument` on any malformed input.
 */
export function parseTonAddress(input: string): TonAddress {
  const s = input.trim();
  const raw = /^(-?\d{1,3}):([0-9a-fA-F]{64})$/.exec(s);
  if (raw) {
    const workchain = Number(raw[1]);
    if (workchain < -128 || workchain > 127) bad("workchain out of range");
    return { workchain, hash: hexToBytes(raw[2]!), bounceable: true, testOnly: false };
  }
  if (!/^[A-Za-z0-9+/_-]{48}$/.test(s)) bad("expected 48-char user-friendly or wc:hex form");
  const bytes = base64.decode(s.replace(/-/g, "+").replace(/_/g, "/"));
  const crc = crc16(bytes.subarray(0, 34));
  if (bytes[34] !== crc >> 8 || bytes[35] !== (crc & 0xff)) bad("checksum mismatch");
  const tag = bytes[0]!;
  const testOnly = (tag & 0x80) !== 0;
  const kind = tag & 0x7f;
  if (kind !== 0x11 && kind !== 0x51) bad("unknown address tag");
  const wc = bytes[1]!;
  return {
    workchain: wc > 127 ? wc - 256 : wc,
    hash: bytes.slice(2, 34),
    bounceable: kind === 0x11,
    testOnly,
  };
}

function bad(why: string): never {
  throw new GrayError({ code: "invalid_argument", message: `Invalid TON address: ${why}` });
}

export function sameTonAccount(a: string, b: string): boolean {
  try {
    const x = parseTonAddress(a);
    const y = parseTonAddress(b);
    return x.workchain === y.workchain && bytesToHex(x.hash) === bytesToHex(y.hash);
  } catch {
    return false;
  }
}
