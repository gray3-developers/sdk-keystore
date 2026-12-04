import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { GrayError } from "@gray3/core";
import { bytesToHex, concatBytes } from "../util.js";

/**
 * Hedera transaction signing without @hashgraph/sdk (HAPI protobufs):
 *
 *   TransactionList   { repeated Transaction transaction_list = 1; }
 *   Transaction       { bytes signedTransactionBytes = 5; }
 *   SignedTransaction { bytes bodyBytes = 1; SignatureMap sigMap = 2; }
 *   SignatureMap      { repeated SignaturePair sigPair = 1; }
 *   SignaturePair     { bytes pubKeyPrefix = 1; bytes ECDSA_secp256k1 = 6; … }
 *
 * Each node's body is signed with ECDSA(secp256k1) over keccak256(bodyBytes),
 * like `@hashgraph/sdk` `PrivateKey.fromBytesECDSA(k)` + `Transaction.sign`.
 */

type Field = { no: number; wire: number; value: Uint8Array | bigint; raw: Uint8Array };

function fail(msg: string): never {
  throw new GrayError({ code: "invalid_argument", message: `Hedera transaction: ${msg}` });
}

function readVarint(b: Uint8Array, pos: number): [bigint, number] {
  let v = 0n;
  for (let shift = 0n, i = pos; i < b.length && shift < 70n; i++, shift += 7n) {
    v |= BigInt(b[i]! & 0x7f) << shift;
    if ((b[i]! & 0x80) === 0) return [v, i + 1];
  }
  return fail("truncated varint");
}

function parse(b: Uint8Array): Field[] {
  const out: Field[] = [];
  let pos = 0;
  while (pos < b.length) {
    const start = pos;
    const [key, p1] = readVarint(b, pos);
    const no = Number(key >> 3n);
    const wire = Number(key & 7n);
    if (no === 0) fail("field number 0");
    let value: Uint8Array | bigint;
    if (wire === 0) {
      [value, pos] = readVarint(b, p1);
    } else if (wire === 2) {
      const [len, p2] = readVarint(b, p1);
      const end = p2 + Number(len);
      if (len > BigInt(b.length) || end > b.length) fail("truncated field");
      value = b.subarray(p2, end);
      pos = end;
    } else if (wire === 1 || wire === 5) {
      const n = wire === 1 ? 8 : 4;
      if (p1 + n > b.length) fail("truncated fixed field");
      value = b.subarray(p1, p1 + n);
      pos = p1 + n;
    } else {
      return fail(`unsupported wire type ${wire}`);
    }
    out.push({ no, wire, value, raw: b.subarray(start, pos) });
  }
  return out;
}

function varint(n: number): Uint8Array {
  const out: number[] = [];
  while (n > 0x7f) {
    out.push((n & 0x7f) | 0x80);
    n = Math.floor(n / 128);
  }
  out.push(n);
  return Uint8Array.from(out);
}

function lenField(no: number, bytes: Uint8Array): Uint8Array {
  return concatBytes(varint((no << 3) | 2), varint(bytes.length), bytes);
}

function bytesOf(f: Field): Uint8Array {
  if (!(f.value instanceof Uint8Array) || f.wire !== 2) fail(`field ${f.no} must be bytes`);
  return f.value;
}

function signSignedTransaction(signed: Uint8Array, privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  const fields = parse(signed);
  const body = fields.filter((f) => f.no === 1);
  if (body.length !== 1) fail("SignedTransaction must have exactly one bodyBytes");
  const bodyBytes = bytesOf(body[0]!);
  const pairs: Uint8Array[] = [];
  const pubHex = bytesToHex(publicKey);
  let alreadySigned = false;
  for (const f of fields.filter((x) => x.no === 2)) {
    for (const pair of parse(bytesOf(f))) {
      if (pair.no !== 1) fail("unexpected SignatureMap field");
      const pairBytes = bytesOf(pair);
      const prefix = parse(pairBytes).find((x) => x.no === 1);
      if (prefix && bytesToHex(bytesOf(prefix)) === pubHex) alreadySigned = true;
      pairs.push(pairBytes);
    }
  }
  if (!alreadySigned) {
    const sig = secp256k1.sign(keccak_256(bodyBytes), privateKey, { lowS: true }).toCompactRawBytes();
    pairs.push(concatBytes(lenField(1, publicKey), lenField(6, sig)));
  }
  const sigMap = concatBytes(...pairs.map((p) => lenField(1, p)));
  const rest = fields.filter((f) => f.no !== 1 && f.no !== 2).map((f) => f.raw);
  return concatBytes(lenField(1, bodyBytes), lenField(2, sigMap), ...rest);
}

function signTransaction(tx: Uint8Array, privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  const fields = parse(tx);
  const signed = fields.filter((f) => f.no === 5);
  if (signed.length !== 1 || fields.length !== 1) {
    fail("only signedTransactionBytes transactions are supported");
  }
  return lenField(5, signSignedTransaction(bytesOf(signed[0]!), privateKey, publicKey));
}

/** Sign a serialized Hedera `TransactionList` (or single `Transaction`) with a secp256k1 key. */
export function signHederaTransactionBytes(bytes: Uint8Array, privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== 32) fail("signing requires a 32-byte ECDSA secp256k1 private key");
  const publicKey = secp256k1.getPublicKey(privateKey, true);
  const top = parse(bytes);
  if (top.length === 0) fail("empty payload");
  if (top.every((f) => f.no === 1 && f.wire === 2)) {
    return concatBytes(...top.map((f) => lenField(1, signTransaction(bytesOf(f), privateKey, publicKey))));
  }
  return signTransaction(bytes, privateKey, publicKey);
}
