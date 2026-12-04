import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { scrypt } from "@noble/hashes/scrypt.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { GrayError } from "@gray3/core";
import type { SecretEnvelope } from "./types.js";

/** Default cost for new envelopes (~128 MiB, a few hundred ms on desktop). */
const SCRYPT_N = 2 ** 17;
const SCRYPT_R = 8;
const SCRYPT_P = 1;

const SCRYPT_MIN_N = 2 ** 14;
const SCRYPT_MAX_N = 2 ** 20;
const SCRYPT_MAX_R = 16;
const SCRYPT_MAX_P = 4;
/** Same ceiling as @noble/hashes' default `maxmem` (1 GiB + 1 KiB). */
const SCRYPT_MAX_MEM = 1024 ** 3 + 1024;

const KEY_LEN = 32;
const SALT_LEN = 16;
const NONCE_LEN = 24;

export type ScryptParams = { N: number; r: number; p: number };

/** What an envelope belongs to — bound into the AEAD tag (v2). */
export type EnvelopeContext = { walletId: string; kind: string };

export type SealMode =
  | { mode: "password"; password: string }
  | { mode: "keyring"; keyring: PasswordKeyring }
  | { mode: "raw"; key: Uint8Array }
  | { mode: "none" };

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Invalid hex",
    });
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  return bytesToHex(bytes);
}

export function fromHex(hex: string): Uint8Array {
  return hexToBytes(hex.replace(/^0x/, ""));
}

export function randomKey(bytes = KEY_LEN): Uint8Array {
  return randomBytes(bytes);
}

/** Constant-time equality for equal-length byte arrays. */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** Constant-time string equality (compares SHA-256 digests). */
export function timingSafeEqualStrings(a: string, b: string): boolean {
  const enc = new TextEncoder();
  return timingSafeEqual(sha256(enc.encode(a)), sha256(enc.encode(b)));
}

/**
 * Reject scrypt parameters outside the supported envelope range, so a
 * tampered envelope cannot make unlock hang or exhaust memory.
 */
export function assertScryptParams(params: ScryptParams): void {
  const { N, r, p } = params;
  const ok =
    Number.isInteger(N) &&
    N >= SCRYPT_MIN_N &&
    N <= SCRYPT_MAX_N &&
    (N & (N - 1)) === 0 &&
    Number.isInteger(r) &&
    r >= 1 &&
    r <= SCRYPT_MAX_R &&
    Number.isInteger(p) &&
    p >= 1 &&
    p <= SCRYPT_MAX_P &&
    128 * r * (N + p) <= SCRYPT_MAX_MEM;
  if (!ok) {
    throw new GrayError({
      code: "invalid_argument",
      message: `Unsupported scrypt parameters (N=${N}, r=${r}, p=${p})`,
    });
  }
}

/** Derive a 32-byte key from password + salt (scrypt). */
export function deriveKeyFromPassword(
  password: string,
  salt: Uint8Array,
  params?: Partial<ScryptParams>,
): Uint8Array {
  const full: ScryptParams = {
    N: params?.N ?? SCRYPT_N,
    r: params?.r ?? SCRYPT_R,
    p: params?.p ?? SCRYPT_P,
  };
  assertScryptParams(full);
  return scrypt(password, salt, { ...full, dkLen: KEY_LEN });
}

/**
 * Per-session password key cache: one scrypt derivation per distinct salt
 * instead of one per seal/open. New envelopes in a session share one salt
 * (each still gets a fresh random XChaCha nonce).
 */
export class PasswordKeyring {
  private readonly keys = new Map<string, Uint8Array>();
  private sealing: { salt: Uint8Array; key: Uint8Array; params: ScryptParams } | null = null;
  private cleared = false;

  constructor(
    readonly password: string,
    private readonly params: ScryptParams = { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P },
  ) {
    assertScryptParams(params);
  }

  keyFor(salt: Uint8Array, params: ScryptParams): Uint8Array {
    this.assertLive();
    const id = `${bytesToHex(salt)}:${params.N}:${params.r}:${params.p}`;
    let key = this.keys.get(id);
    if (!key) {
      key = deriveKeyFromPassword(this.password, salt, params);
      this.keys.set(id, key);
    }
    return key;
  }

  sealKey(): { salt: Uint8Array; key: Uint8Array; params: ScryptParams } {
    this.assertLive();
    if (!this.sealing) {
      const salt = randomBytes(SALT_LEN);
      this.sealing = { salt, key: this.keyFor(salt, this.params), params: this.params };
    }
    return this.sealing;
  }

  clear(): void {
    for (const key of this.keys.values()) key.fill(0);
    this.keys.clear();
    this.sealing = null;
    this.cleared = true;
  }

  private assertLive(): void {
    if (this.cleared) {
      throw new GrayError({ code: "unauthorized", message: "Keystore is locked" });
    }
  }
}

function aadFor(context: EnvelopeContext): Uint8Array {
  if (!context.kind || context.kind.includes(":")) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Envelope kind must be non-empty and must not contain ':'",
    });
  }
  return new TextEncoder().encode(
    `gray-keystore:v2:${context.walletId}:${context.kind}`,
  );
}

export function encryptUtf8(
  plaintext: string,
  key: Uint8Array,
  aad?: Uint8Array,
): {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
} {
  if (key.length !== KEY_LEN) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Encryption key must be 32 bytes",
    });
  }
  const nonce = randomBytes(NONCE_LEN);
  const cipher = xchacha20poly1305(key, nonce, aad);
  const ciphertext = cipher.encrypt(new TextEncoder().encode(plaintext));
  return { nonce, ciphertext };
}

export function decryptUtf8(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  key: Uint8Array,
  aad?: Uint8Array,
): string {
  try {
    const cipher = xchacha20poly1305(key, nonce, aad);
    const plain = cipher.decrypt(ciphertext);
    return new TextDecoder().decode(plain);
  } catch {
    throw new GrayError({
      code: "unauthorized",
      message: "Decryption failed — wrong key or corrupted data",
    });
  }
}

/**
 * Seal a secret into a v2 envelope. The `context` (wallet id + kind) is bound
 * as AEAD associated data, so an envelope cannot be swapped onto another wallet.
 */
export function sealSecret(
  plaintextJson: string,
  opts: SealMode,
  context: EnvelopeContext,
): SecretEnvelope {
  const aad = aadFor(context);
  if (opts.mode === "none") {
    return {
      v: 2,
      kdf: "none",
      salt: "",
      nonce: "",
      ciphertext: bytesToHex(new TextEncoder().encode(plaintextJson)),
    };
  }

  let salt: Uint8Array;
  let key: Uint8Array;
  let params: ScryptParams | undefined;
  if (opts.mode === "password") {
    salt = randomBytes(SALT_LEN);
    params = { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P };
    key = deriveKeyFromPassword(opts.password, salt, params);
  } else if (opts.mode === "keyring") {
    ({ salt, key, params } = opts.keyring.sealKey());
  } else {
    salt = randomBytes(SALT_LEN);
    key = opts.key;
  }

  const { nonce, ciphertext } = encryptUtf8(plaintextJson, key, aad);
  if (opts.mode === "password") key.fill(0);
  const env: SecretEnvelope = {
    v: 2,
    kdf: params ? "scrypt" : "raw",
    salt: bytesToHex(salt),
    nonce: bytesToHex(nonce),
    ciphertext: bytesToHex(ciphertext),
  };
  if (params) {
    env.N = params.N;
    env.r = params.r;
    env.p = params.p;
  }
  return env;
}

/** Open a v2 envelope; `context` must match the one it was sealed with. */
export function openSecret(
  envelope: SecretEnvelope,
  opts: SealMode,
  context: EnvelopeContext,
): string {
  if (envelope.v !== 2) {
    throw new GrayError({
      code: "invalid_argument",
      message: `Unsupported secret envelope v${(envelope as { v: unknown }).v}`,
    });
  }
  if (envelope.kdf === "none" || opts.mode === "none") {
    if (envelope.kdf !== "none") {
      throw new GrayError({
        code: "invalid_argument",
        message: "Envelope is encrypted — open with password or raw key",
      });
    }
    return new TextDecoder().decode(hexToBytes(envelope.ciphertext));
  }
  const aad = aadFor(context);
  const salt = hexToBytes(envelope.salt);
  let key: Uint8Array;
  let derived = false;
  if (opts.mode === "password" || opts.mode === "keyring") {
    if (envelope.kdf !== "scrypt") {
      throw new GrayError({
        code: "invalid_argument",
        message: "Envelope was not sealed with a password",
      });
    }
    if (envelope.N === undefined || envelope.r === undefined || envelope.p === undefined) {
      throw new GrayError({
        code: "invalid_argument",
        message: "scrypt envelope is missing N/r/p",
      });
    }
    const params: ScryptParams = {
      N: envelope.N,
      r: envelope.r,
      p: envelope.p,
    };
    assertScryptParams(params);
    if (opts.mode === "keyring") {
      key = opts.keyring.keyFor(salt, params);
    } else {
      key = deriveKeyFromPassword(opts.password, salt, params);
      derived = true;
    }
  } else {
    if (envelope.kdf !== "raw") {
      throw new GrayError({
        code: "invalid_argument",
        message: "Envelope was not sealed with a raw key",
      });
    }
    key = opts.key;
  }
  try {
    return decryptUtf8(
      hexToBytes(envelope.ciphertext),
      hexToBytes(envelope.nonce),
      key,
      aad,
    );
  } finally {
    if (derived) key.fill(0);
  }
}

export {
  SCRYPT_N,
  SCRYPT_R,
  SCRYPT_P,
  SCRYPT_MIN_N,
  SCRYPT_MAX_N,
  SCRYPT_MAX_R,
  SCRYPT_MAX_P,
  KEY_LEN,
};
