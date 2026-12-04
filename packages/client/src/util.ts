import { base64 } from "@scure/base";
import { GrayError } from "@gray3/core";

const HEX_RE = /^(0x)?[0-9a-fA-F]*$/;

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Strict hex decode — optional `0x`, even length, `[0-9a-fA-F]` only. */
export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || !HEX_RE.test(hex)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Invalid hex string",
    });
  }
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Invalid hex length",
    });
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function toBase64(bytes: Uint8Array): string {
  return base64.encode(bytes);
}

/** Strict RFC 4648 base64 decode (padding required). */
export function fromBase64(b64: string, field = "base64"): Uint8Array {
  try {
    return base64.decode(b64.trim());
  } catch {
    throw new GrayError({
      code: "invalid_argument",
      message: `${field} is not valid base64`,
    });
  }
}

export function zeroize(buf: Uint8Array | null | undefined): void {
  buf?.fill(0);
}

/** Constant-time byte comparison (length leak only). */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** Strict non-negative decimal integer string (no sign, no separators). */
export function requireDecimalString(value: unknown, field: string): string {
  const s = typeof value === "bigint" ? value.toString() : String(value ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new GrayError({
      code: "invalid_argument",
      message: `${field} must be a non-negative decimal integer string`,
    });
  }
  return s;
}
