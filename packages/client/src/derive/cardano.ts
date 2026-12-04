import { ed25519 } from "@noble/curves/ed25519";
import { blake2b } from "@noble/hashes/blake2b";
import { hmac } from "@noble/hashes/hmac";
import { pbkdf2 } from "@noble/hashes/pbkdf2";
import { sha512 } from "@noble/hashes/sha512";
import { base58, bech32 } from "@scure/base";
import { GrayError } from "@gray3/core";
import { concatBytes } from "../util.js";

/**
 * Cardano keys, addresses and transaction witnesses without
 * cardano-serialization-lib (byte-for-byte checked against CSL in tests):
 *
 * - Icarus master key from BIP-39 entropy (CIP-3)
 * - BIP32-Ed25519 child derivation, V2 scheme (Khovratovich–Law)
 * - Ed25519 signing with an extended (kL ‖ kR) key
 * - Shelley base / enterprise addresses (CIP-19)
 */

const N = ed25519.CURVE.n;
const HARDENED = 0x8000_0000;

function leToBigInt(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]!);
  return v;
}

function bigIntToLe(v: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

/** Public key A = kL·B for an extended secret (kL is used modulo the group order). */
function extendedPublic(kL: Uint8Array): Uint8Array {
  const s = leToBigInt(kL) % N;
  if (s === 0n) throw new GrayError({ code: "invalid_argument", message: "Invalid Cardano extended key" });
  return ed25519.ExtendedPoint.BASE.multiply(s).toRawBytes();
}

type XPrv = { kL: Uint8Array; kR: Uint8Array; chainCode: Uint8Array };

function icarusRoot(entropy: Uint8Array, passphrase: Uint8Array): XPrv {
  const x = pbkdf2(sha512, passphrase, entropy, { c: 4096, dkLen: 96 });
  x[0]! &= 0b1111_1000;
  x[31]! &= 0b0001_1111;
  x[31]! |= 0b0100_0000;
  return { kL: x.slice(0, 32), kR: x.slice(32, 64), chainCode: x.slice(64, 96) };
}

function deriveChild(parent: XPrv, index: number): XPrv {
  const idx = u32le(index);
  let z: Uint8Array;
  let i: Uint8Array;
  if (index >= HARDENED) {
    const key = concatBytes(parent.kL, parent.kR);
    z = hmac(sha512, parent.chainCode, concatBytes(Uint8Array.of(0x00), key, idx));
    i = hmac(sha512, parent.chainCode, concatBytes(Uint8Array.of(0x01), key, idx));
  } else {
    const pub = extendedPublic(parent.kL);
    z = hmac(sha512, parent.chainCode, concatBytes(Uint8Array.of(0x02), pub, idx));
    i = hmac(sha512, parent.chainCode, concatBytes(Uint8Array.of(0x03), pub, idx));
  }
  const mod256 = (1n << 256n) - 1n;
  const kL = (leToBigInt(parent.kL) + 8n * leToBigInt(z.subarray(0, 28))) & mod256;
  const kR = (leToBigInt(parent.kR) + leToBigInt(z.subarray(32, 64))) & mod256;
  return { kL: bigIntToLe(kL, 32), kR: bigIntToLe(kR, 32), chainCode: i.slice(32, 64) };
}

export type CardanoKey = {
  /** 64-byte extended secret (kL ‖ kR), or the 32-byte normal ed25519 seed. */
  extended: Uint8Array;
  publicKey: Uint8Array;
};

/** CIP-1852 payment (`0/index`) and stake (`2/0`) keys of account 0. */
export function deriveCardanoAccountKeys(input: {
  entropy: Uint8Array;
  passphrase: Uint8Array;
  index: number;
}): { payment: CardanoKey; stake: CardanoKey } {
  if (!Number.isSafeInteger(input.index) || input.index < 0 || input.index >= HARDENED) {
    throw new GrayError({ code: "invalid_argument", message: "Cardano address index out of range" });
  }
  const account = [HARDENED + 1852, HARDENED + 1815, HARDENED + 0].reduce(
    deriveChild,
    icarusRoot(input.entropy, input.passphrase),
  );
  const toKey = (x: XPrv): CardanoKey => ({
    extended: concatBytes(x.kL, x.kR),
    publicKey: extendedPublic(x.kL),
  });
  return {
    payment: toKey(deriveChild(deriveChild(account, 0), input.index)),
    stake: toKey(deriveChild(deriveChild(account, 2), 0)),
  };
}

/** 32-byte normal ed25519 seed or 64-byte extended secret → key (CSL `from_normal_bytes` / `from_extended_bytes`). */
export function cardanoKeyFromBytes(raw: Uint8Array): CardanoKey {
  if (raw.length === 32) return { extended: raw, publicKey: ed25519.getPublicKey(raw) };
  if (raw.length === 64) return { extended: raw, publicKey: extendedPublic(raw.subarray(0, 32)) };
  throw new GrayError({
    code: "invalid_argument",
    message: "Cardano private key must be 32 (normal) or 64 (extended) bytes",
  });
}

/** Ed25519 signature with a Cardano key (normal seed or extended kL ‖ kR). */
export function cardanoSign(raw: Uint8Array, message: Uint8Array): Uint8Array {
  if (raw.length === 32) return ed25519.sign(message, raw);
  if (raw.length !== 64) cardanoKeyFromBytes(raw);
  const kL = raw.subarray(0, 32);
  const kR = raw.subarray(32, 64);
  const a = leToBigInt(kL) % N;
  const pub = extendedPublic(kL);
  const r = leToBigInt(sha512(concatBytes(kR, message))) % N;
  const R = (r === 0n ? ed25519.ExtendedPoint.ZERO : ed25519.ExtendedPoint.BASE.multiply(r)).toRawBytes();
  const h = leToBigInt(sha512(concatBytes(R, pub, message))) % N;
  const s = (r + h * a) % N;
  return concatBytes(R, bigIntToLe(s, 32));
}

export function cardanoKeyHash(publicKey: Uint8Array): Uint8Array {
  return blake2b(publicKey, { dkLen: 28 });
}

/** Mainnet base address (payment + stake key hashes) or enterprise address (payment only). */
export function cardanoAddressFromKeys(paymentPub: Uint8Array, stakePub?: Uint8Array): string {
  const bytes = stakePub
    ? concatBytes(Uint8Array.of(0x01), cardanoKeyHash(paymentPub), cardanoKeyHash(stakePub))
    : concatBytes(Uint8Array.of(0x61), cardanoKeyHash(paymentPub));
  return bech32.encode("addr", bech32.toWords(bytes), false);
}

function readVarUint(bytes: Uint8Array, offset: number): number {
  let v = 0;
  for (let i = offset; i < bytes.length; i++) {
    v = v * 128 + (bytes[i]! & 0x7f);
    if (v > Number.MAX_SAFE_INTEGER) break;
    if ((bytes[i]! & 0x80) === 0) return i + 1;
  }
  throw new GrayError({ code: "invalid_argument", message: "Invalid Cardano pointer address" });
}

/**
 * Validate a Shelley address's binary form (CIP-19) and return its network id.
 * Types 0–3 base (57 bytes), 4–5 pointer, 6–7 enterprise (29), 14–15 reward (29).
 */
export function cardanoAddressNetwork(bytes: Uint8Array): number {
  const header = bytes[0];
  if (header === undefined) throw new GrayError({ code: "invalid_argument", message: "Empty Cardano address" });
  const type = header >> 4;
  const len = bytes.length;
  const ok =
    (type <= 3 && len === 57) ||
    ((type === 6 || type === 7 || type === 14 || type === 15) && len === 29) ||
    ((type === 4 || type === 5) &&
      len > 29 &&
      readVarUint(bytes, readVarUint(bytes, readVarUint(bytes, 29))) === len);
  if (!ok) throw new GrayError({ code: "invalid_argument", message: "Invalid Cardano address payload" });
  return header & 0x0f;
}

/** Strict mainnet payment address (`addr1…`) check; returns the raw bytes. */
export function decodeCardanoMainnetAddress(address: string): Uint8Array {
  let decoded;
  try {
    decoded = bech32.decode(address as `${string}1${string}`, false);
  } catch {
    throw new GrayError({ code: "invalid_argument", message: "Invalid Cardano bech32 address" });
  }
  if (decoded.prefix !== "addr") {
    throw new GrayError({ code: "invalid_argument", message: "Expected Cardano mainnet addr1… address" });
  }
  const bytes = bech32.fromWords(decoded.words);
  if (bytes[0]! >> 4 > 7) {
    throw new GrayError({ code: "invalid_argument", message: "Cardano reward addresses cannot receive payments" });
  }
  if (cardanoAddressNetwork(bytes) !== 1) {
    throw new GrayError({ code: "invalid_argument", message: "Cardano address is not mainnet" });
  }
  return bytes;
}

/** Human form of an output address: bech32 for Shelley, base58 for Byron. */
export function cardanoAddressToString(bytes: Uint8Array): string {
  const type = (bytes[0] ?? 0xff) >> 4;
  if (type === 8) return base58.encode(bytes);
  const network = cardanoAddressNetwork(bytes);
  const prefix = type >= 14 ? (network === 1 ? "stake" : "stake_test") : network === 1 ? "addr" : "addr_test";
  return bech32.encode(prefix, bech32.toWords(bytes), false);
}

// ─── Minimal CBOR reader (RFC 8949) for transaction bodies ──────────────────

type Cbor =
  | { t: "uint"; v: bigint }
  | { t: "nint"; v: bigint }
  | { t: "bytes"; v: Uint8Array }
  | { t: "text"; v: string }
  | { t: "array"; v: Cbor[] }
  | { t: "map"; v: Array<[Cbor, Cbor]> }
  | { t: "tag"; tag: bigint; v: Cbor }
  | { t: "simple"; v: number };

function cborError(msg: string): never {
  throw new GrayError({ code: "invalid_argument", message: `Cardano CBOR: ${msg}` });
}

class CborReader {
  pos = 0;
  constructor(private readonly b: Uint8Array) {}

  private byte(): number {
    const v = this.b[this.pos++];
    if (v === undefined) cborError("unexpected end of input");
    return v;
  }

  private arg(info: number): bigint {
    if (info < 24) return BigInt(info);
    const n = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : cborError("bad length");
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(this.byte());
    return v;
  }

  private count(v: bigint): number {
    if (v > BigInt(this.b.length)) cborError("length exceeds input");
    return Number(v);
  }

  item(depth = 0): Cbor {
    if (depth > 64) cborError("nesting too deep");
    const ib = this.byte();
    const major = ib >> 5;
    const info = ib & 0x1f;
    if (info === 31) {
      if (major === 4 || major === 5) {
        const items: Cbor[] = [];
        while (this.b[this.pos] !== 0xff) items.push(this.item(depth + 1));
        this.pos++;
        if (major === 4) return { t: "array", v: items };
        if (items.length % 2) cborError("odd indefinite map");
        const pairs: Array<[Cbor, Cbor]> = [];
        for (let i = 0; i < items.length; i += 2) pairs.push([items[i]!, items[i + 1]!]);
        return { t: "map", v: pairs };
      }
      if (major === 2) {
        const chunks: Uint8Array[] = [];
        while (this.b[this.pos] !== 0xff) {
          const c = this.item(depth + 1);
          if (c.t !== "bytes") cborError("bad bytes chunk");
          chunks.push(c.v);
        }
        this.pos++;
        return { t: "bytes", v: concatBytes(...chunks) };
      }
      cborError("unsupported indefinite item");
    }
    if (major === 7) {
      if (info >= 25 && info <= 27) cborError("floats are not expected");
      return { t: "simple", v: info === 24 ? this.byte() : info };
    }
    const arg = this.arg(info);
    switch (major) {
      case 0:
        return { t: "uint", v: arg };
      case 1:
        return { t: "nint", v: -1n - arg };
      case 2: {
        const n = this.count(arg);
        const v = this.b.slice(this.pos, this.pos + n);
        if (v.length !== n) cborError("truncated bytes");
        this.pos += n;
        return { t: "bytes", v };
      }
      case 3: {
        const n = this.count(arg);
        const v = this.b.subarray(this.pos, this.pos + n);
        if (v.length !== n) cborError("truncated text");
        this.pos += n;
        return { t: "text", v: new TextDecoder().decode(v) };
      }
      case 4: {
        const n = this.count(arg);
        const v: Cbor[] = [];
        for (let i = 0; i < n; i++) v.push(this.item(depth + 1));
        return { t: "array", v };
      }
      case 5: {
        const n = this.count(arg);
        const v: Array<[Cbor, Cbor]> = [];
        for (let i = 0; i < n; i++) v.push([this.item(depth + 1), this.item(depth + 1)]);
        return { t: "map", v };
      }
      default:
        return { t: "tag", tag: arg, v: this.item(depth + 1) };
    }
  }
}

function mapGet(m: Cbor, key: number): Cbor | undefined {
  if (m.t !== "map") cborError("expected map");
  return m.v.find(([k]) => k.t === "uint" && k.v === BigInt(key))?.[1];
}

function untag(c: Cbor): Cbor {
  return c.t === "tag" ? c.v : c;
}

export type CardanoOutput = { address: string; coin: bigint; hasAssets: boolean };

/** Decode the outputs of a Cardano transaction body (legacy array or post-Alonzo map outputs). */
export function decodeCardanoTxBody(body: Uint8Array): { outputs: CardanoOutput[] } {
  const r = new CborReader(body);
  const root = r.item();
  if (r.pos !== body.length) cborError("trailing bytes after body");
  const outs = mapGet(root, 1);
  if (!outs) cborError("body has no outputs");
  const list = untag(outs);
  if (list.t !== "array") cborError("outputs must be an array");
  return {
    outputs: list.v.map((o) => {
      const addr = o.t === "array" ? o.v[0] : mapGet(o, 0);
      const amount = o.t === "array" ? o.v[1] : mapGet(o, 1);
      if (addr?.t !== "bytes" || !amount) cborError("malformed output");
      let coin: Cbor | undefined = amount;
      let hasAssets = false;
      if (amount.t === "array") {
        coin = amount.v[0];
        hasAssets = amount.v[1]?.t === "map" && amount.v[1].v.length > 0;
      }
      if (coin?.t !== "uint") cborError("output coin must be an unsigned integer");
      return { address: cardanoAddressToString(addr.v), coin: coin.v, hasAssets };
    }),
  };
}

function cborHead(major: number, n: number): Uint8Array {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 0x100) return Uint8Array.of((major << 5) | 24, n);
  return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
}

/** blake2b-256 of the body bytes as received (the transaction id). */
export function cardanoTxHash(body: Uint8Array): Uint8Array {
  return blake2b(body, { dkLen: 32 });
}

/**
 * Signed transaction `[body, {0: 258([[vkey, sig]])}, true, null]` — the
 * encoding CSL 17 produces for `Transaction.new(body, witnesses)`.
 */
export function encodeSignedCardanoTx(body: Uint8Array, publicKey: Uint8Array, signature: Uint8Array): Uint8Array {
  const witness = concatBytes(cborHead(4, 2), cborHead(2, 32), publicKey, cborHead(2, 64), signature);
  const witnessSet = concatBytes(
    cborHead(5, 1),
    cborHead(0, 0),
    Uint8Array.of(0xd9, 0x01, 0x02),
    cborHead(4, 1),
    witness,
  );
  return concatBytes(cborHead(4, 4), body, witnessSet, Uint8Array.of(0xf5, 0xf6));
}
