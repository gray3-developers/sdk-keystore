import { GrayError } from "@gray3/core";

/**
 * Minimal binary readers used to verify server-built payloads before signing
 * (protobuf for Tron/Hedera, Borsh for NEAR, BCS for Aptos/Movement/Sui).
 * Every reader throws on truncated / malformed input.
 */

export function malformed(what: string): never {
  throw new GrayError({
    code: "invalid_argument",
    message: `Prepared transaction rejected: malformed ${what}`,
  });
}

// ─── Protobuf ────────────────────────────────────────────────────────────────

export type ProtoField = {
  field: number;
  wire: number;
  /** Varint / fixed value. */
  int?: bigint;
  /** Length-delimited payload. */
  bytes?: Uint8Array;
};

function readVarint(buf: Uint8Array, pos: number): [bigint, number] {
  let result = 0n;
  let shift = 0n;
  for (let i = 0; i < 10; i++) {
    if (pos >= buf.length) malformed("protobuf varint");
    const b = buf[pos++]!;
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return [result, pos];
    shift += 7n;
  }
  return malformed("protobuf varint");
}

/** Decode one protobuf message level into its fields (repeated fields keep order). */
export function decodeProto(buf: Uint8Array): ProtoField[] {
  const out: ProtoField[] = [];
  let pos = 0;
  while (pos < buf.length) {
    const [key, p1] = readVarint(buf, pos);
    pos = p1;
    const field = Number(key >> 3n);
    const wire = Number(key & 7n);
    if (field === 0) malformed("protobuf field number");
    if (wire === 0) {
      const [v, p2] = readVarint(buf, pos);
      pos = p2;
      out.push({ field, wire, int: v });
    } else if (wire === 2) {
      const [len, p2] = readVarint(buf, pos);
      const end = p2 + Number(len);
      if (len > BigInt(buf.length) || end > buf.length) malformed("protobuf length");
      out.push({ field, wire, bytes: buf.subarray(p2, end) });
      pos = end;
    } else if (wire === 1 || wire === 5) {
      const n = wire === 1 ? 8 : 4;
      if (pos + n > buf.length) malformed("protobuf fixed");
      let v = 0n;
      for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(buf[pos + i]!);
      pos += n;
      out.push({ field, wire, int: v });
    } else {
      malformed("protobuf wire type");
    }
  }
  return out;
}

export function protoBytes(fields: ProtoField[], field: number): Uint8Array | undefined {
  return fields.find((f) => f.field === field && f.wire === 2)?.bytes;
}

export function protoInt(fields: ProtoField[], field: number): bigint | undefined {
  return fields.find((f) => f.field === field && f.wire !== 2)?.int;
}

// ─── Borsh / BCS cursor ─────────────────────────────────────────────────────

export class ByteReader {
  private pos = 0;
  constructor(
    private readonly buf: Uint8Array,
    private readonly label: string,
  ) {}

  get offset(): number {
    return this.pos;
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  bytes(n: number): Uint8Array {
    if (!Number.isInteger(n) || n < 0 || this.pos + n > this.buf.length) {
      malformed(this.label);
    }
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  u8(): number {
    return this.bytes(1)[0]!;
  }

  u32(): number {
    const b = this.bytes(4);
    return (b[0]! | (b[1]! << 8) | (b[2]! << 16)) + b[3]! * 0x1000000;
  }

  /** Little-endian unsigned integer of `n` bytes. */
  uintLE(n: number): bigint {
    const b = this.bytes(n);
    let v = 0n;
    for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]!);
    return v;
  }

  /** BCS ULEB128 length / variant index (u32 range). */
  uleb(): number {
    let result = 0;
    let shift = 0;
    for (let i = 0; i < 5; i++) {
      const b = this.u8();
      result += (b & 0x7f) * 2 ** shift;
      if ((b & 0x80) === 0) {
        if (result > 0xffffffff) malformed(this.label);
        return result;
      }
      shift += 7;
    }
    return malformed(this.label);
  }

  /** Borsh string: u32 LE length + UTF-8. */
  borshString(): string {
    return new TextDecoder("utf-8", { fatal: true }).decode(this.bytes(this.u32()));
  }

  /** BCS string: ULEB128 length + UTF-8. */
  bcsString(): string {
    return new TextDecoder("utf-8", { fatal: true }).decode(this.bytes(this.uleb()));
  }

  end(): void {
    if (this.pos !== this.buf.length) malformed(`${this.label} (trailing bytes)`);
  }
}

// ─── NEAR Transaction (Borsh, v0 layout) ─────────────────────────────────────

export type NearAction =
  | { kind: "transfer"; deposit: bigint }
  | {
      kind: "function_call";
      methodName: string;
      args: Uint8Array;
      gas: bigint;
      deposit: bigint;
    }
  | { kind: "other"; variant: number };

export type NearTransaction = {
  signerId: string;
  publicKeyType: number;
  publicKey: Uint8Array;
  nonce: bigint;
  receiverId: string;
  actions: NearAction[];
};

/** Decode a Borsh NEAR `Transaction`. Unknown action variants are rejected. */
export function decodeNearTransaction(bytes: Uint8Array): NearTransaction {
  const r = new ByteReader(bytes, "NEAR transaction");
  const signerId = r.borshString();
  const publicKeyType = r.u8();
  const publicKey = r.bytes(publicKeyType === 0 ? 32 : 64);
  const nonce = r.uintLE(8);
  const receiverId = r.borshString();
  r.bytes(32); // block_hash
  const count = r.u32();
  const actions: NearAction[] = [];
  for (let i = 0; i < count; i++) {
    const variant = r.u8();
    if (variant === 3) {
      actions.push({ kind: "transfer", deposit: r.uintLE(16) });
    } else if (variant === 2) {
      const methodName = r.borshString();
      const args = r.bytes(r.u32());
      const gas = r.uintLE(8);
      const deposit = r.uintLE(16);
      actions.push({ kind: "function_call", methodName, args, gas, deposit });
    } else {
      // Remaining variants have variable layouts we do not sign blindly.
      actions.push({ kind: "other", variant });
      break;
    }
  }
  if (actions.every((a) => a.kind !== "other")) r.end();
  return { signerId, publicKeyType, publicKey, nonce, receiverId, actions };
}

// ─── Aptos / Movement RawTransaction (BCS) ──────────────────────────────────

export type AptosEntryFunction = {
  moduleAddress: Uint8Array;
  moduleName: string;
  functionName: string;
  typeArgs: string[];
  args: Uint8Array[];
};

export type AptosRawTransaction = {
  sender: Uint8Array;
  sequenceNumber: bigint;
  /** `null` when the payload is not an entry function. */
  entryFunction: AptosEntryFunction | null;
};

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Move `TypeTag` (BCS) — same encoding on Aptos, Movement and Sui. */
export function readTypeTag(r: ByteReader, depth = 0): string {
  if (depth > 8) malformed("Aptos type tag (too deep)");
  const tag = r.uleb();
  switch (tag) {
    case 0: return "bool";
    case 1: return "u8";
    case 2: return "u64";
    case 3: return "u128";
    case 4: return "address";
    case 5: return "signer";
    case 6: return `vector<${readTypeTag(r, depth + 1)}>`;
    case 7: {
      const addr = r.bytes(32);
      const mod = r.bcsString();
      const name = r.bcsString();
      const n = r.uleb();
      const params: string[] = [];
      for (let i = 0; i < n; i++) params.push(readTypeTag(r, depth + 1));
      const base = `0x${hex(addr).replace(/^0+(?=.)/, "")}::${mod}::${name}`;
      return params.length ? `${base}<${params.join(", ")}>` : base;
    }
    case 8: return "u16";
    case 9: return "u32";
    case 10: return "u256";
    default:
      return malformed("Aptos type tag");
  }
}

export const APTOS_RAW_TX_PREFIX_SALT = "APTOS::RawTransaction";

/**
 * Decode the BCS `RawTransaction` part of an Aptos signing message
 * (caller strips the 32-byte `sha3_256("APTOS::RawTransaction")` prefix).
 */
export function decodeAptosRawTransaction(bytes: Uint8Array): AptosRawTransaction {
  const r = new ByteReader(bytes, "Aptos RawTransaction");
  const sender = r.bytes(32);
  const sequenceNumber = r.uintLE(8);
  const payloadVariant = r.uleb();
  if (payloadVariant !== 2) {
    return { sender, sequenceNumber, entryFunction: null };
  }
  const moduleAddress = r.bytes(32);
  const moduleName = r.bcsString();
  const functionName = r.bcsString();
  const nTy = r.uleb();
  const typeArgs: string[] = [];
  for (let i = 0; i < nTy; i++) typeArgs.push(readTypeTag(r));
  const nArgs = r.uleb();
  const args: Uint8Array[] = [];
  for (let i = 0; i < nArgs; i++) args.push(r.bytes(r.uleb()));
  return {
    sender,
    sequenceNumber,
    entryFunction: { moduleAddress, moduleName, functionName, typeArgs, args },
  };
}
