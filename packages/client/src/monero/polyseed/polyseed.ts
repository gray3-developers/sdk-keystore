/**
 * Polyseed implementation for Monero 16-word seeds.
 *
 * License: Apache-2.0 / MIT
 * Source: https://github.com/tevador/polyseed
 *         https://github.com/cake-tech/polyseed_dart
 */

import { pbkdf2 } from "@noble/hashes/pbkdf2";
import { sha256 } from "@noble/hashes/sha256";
import { GrayError } from "@gray3/core";
import {
  POLYSEED_NUM_WORDS,
  LEGACY_MONERO_NUM_WORDS,
  SECRET_SIZE,
  SECRET_CLEAR_MASK,
  BIRTHDAY_EPOCH,
  BIRTHDAY_TIME_STEP,
  BIRTHDAY_BIT_MASK,
  FEATURES_BIT_MASK,
  ENCRYPTED_BIT_MASK,
  POLYSEED_COIN,
  PBKDF2_ITERATIONS,
  KEY_SIZE,
  type PolyseedCoin,
} from "./constants.js";
import {
  type PolyseedData,
  coefficientsToData,
  dataToCoefficients,
  encodeChecksum,
  verifyChecksum,
  finalize,
  createPolyseedData,
} from "./gf-poly.js";
import {
  ENGLISH_WORDLIST,
  mnemonicToIndices,
  indicesToMnemonic,
} from "./wordlist.js";

// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

export type MoneroSeedType = "polyseed" | "legacy";

export interface PolyseedDecoded {
  /** Normalized 16-word mnemonic */
  mnemonic: string;
  /** Birthday as Unix timestamp (seconds) */
  birthdayUnix: number;
  /** 32-byte Monero spend secret key */
  spendSecretKey: Uint8Array;
}

export interface CreatePolyseedOptions {
  /** Birthday as Unix timestamp (seconds). Defaults to current time. */
  birthdayUnix?: number;
}

// ─────────────────────────────────────────────────────────────────────────────
// Birthday encoding/decoding
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Encode Unix timestamp to polyseed birthday field (10 bits).
 * Returns 0 for timestamps before the epoch.
 */
function encodeBirthday(unixSeconds: number): number {
  if (unixSeconds < BIRTHDAY_EPOCH) return 0;
  return Math.floor((unixSeconds - BIRTHDAY_EPOCH) / BIRTHDAY_TIME_STEP) & BIRTHDAY_BIT_MASK;
}

/**
 * Decode polyseed birthday field to Unix timestamp.
 */
function decodeBirthday(birthday: number): number {
  return BIRTHDAY_EPOCH + birthday * BIRTHDAY_TIME_STEP;
}

// ─────────────────────────────────────────────────────────────────────────────
// Key derivation
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Store a 32-bit value at offset in little-endian format.
 */
function store32LE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = value & 0xff;
  buf[offset + 1] = (value >> 8) & 0xff;
  buf[offset + 2] = (value >> 16) & 0xff;
  buf[offset + 3] = (value >> 24) & 0xff;
}

/**
 * Derive the Monero spend secret key from polyseed data.
 *
 * Salt format (32 bytes):
 *   - bytes 0-11:  "POLYSEED key"
 *   - byte 13:     0xFF
 *   - byte 14:     0xFF
 *   - byte 15:     0xFF
 *   - bytes 16-19: coin index (LE u32)
 *   - bytes 20-23: birthday (LE u32)
 *   - bytes 24-27: features (LE u32)
 *   - bytes 28-31: 0x00 (padding)
 */
function generateKey(
  data: PolyseedData,
  coin: PolyseedCoin = POLYSEED_COIN.MONERO,
): Uint8Array {
  const salt = new Uint8Array(32);
  const saltText = "POLYSEED key";

  // Write salt header
  for (let i = 0; i < saltText.length; i++) {
    salt[i] = saltText.charCodeAt(i);
  }
  salt[13] = 0xff;
  salt[14] = 0xff;
  salt[15] = 0xff;

  // Domain separation: coin, birthday, features
  store32LE(salt, 16, coin);
  store32LE(salt, 20, data.birthday);
  store32LE(salt, 24, data.features);

  // PBKDF2-SHA256
  return pbkdf2(sha256, data.secret, salt, {
    c: PBKDF2_ITERATIONS,
    dkLen: KEY_SIZE,
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// Features validation
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Check if features are supported (no reserved bits set except encrypted).
 */
function areFeaturesSupported(features: number): boolean {
  const reservedFeatures = FEATURES_BIT_MASK ^ ENCRYPTED_BIT_MASK;
  return (features & reservedFeatures) === 0;
}

/**
 * Check if seed is encrypted.
 */
function isEncrypted(features: number): boolean {
  return (features & ENCRYPTED_BIT_MASK) !== 0;
}

// ─────────────────────────────────────────────────────────────────────────────
// Secure random generation
// ─────────────────────────────────────────────────────────────────────────────

function getSecureRandom(size: number): Uint8Array {
  if (typeof globalThis.crypto?.getRandomValues !== "function") {
    throw new GrayError({
      code: "internal",
      message: "No secure random source available (crypto.getRandomValues)",
    });
  }
  const buf = new Uint8Array(size);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Detect Monero seed type by word count.
 *   - 16 words → polyseed
 *   - 25 words → legacy
 *   - otherwise → undefined
 */
export function detectMoneroSeedType(mnemonic: string): MoneroSeedType | undefined {
  const words = mnemonic.trim().split(/\s+/).filter((w) => w.length > 0);
  if (words.length === POLYSEED_NUM_WORDS) return "polyseed";
  if (words.length === LEGACY_MONERO_NUM_WORDS) return "legacy";
  return undefined;
}

/**
 * Quick check if mnemonic looks like a 16-word polyseed.
 * Does NOT validate the checksum — use decodePolyseed for full validation.
 */
export function isPolyseedMnemonic(mnemonic: string): boolean {
  const words = mnemonic.trim().split(/\s+/).filter((w) => w.length > 0);
  return words.length === POLYSEED_NUM_WORDS;
}

/**
 * Create a new random English Monero polyseed.
 */
export function createPolyseed(
  options: CreatePolyseedOptions = {},
): PolyseedDecoded {
  const birthdayUnix = options.birthdayUnix ?? Math.floor(Date.now() / 1000);
  const birthday = encodeBirthday(birthdayUnix);
  const features = 0; // No features enabled

  // Generate random secret
  const secret = getSecureRandom(SECRET_SIZE);
  const lastByte = secret[SECRET_SIZE - 1] ?? 0;
  secret[SECRET_SIZE - 1] = lastByte & SECRET_CLEAR_MASK;

  // Create polyseed data with checksum
  const data = createPolyseedData(secret, birthday, features);

  // Encode to coefficients and apply Monero coin finalization
  const coefficients = dataToCoefficients(data, data.checksum);
  finalize(coefficients, POLYSEED_COIN.MONERO);

  // Encode to mnemonic
  const mnemonic = indicesToMnemonic(coefficients);

  // Generate spend key
  const spendSecretKey = generateKey(data, POLYSEED_COIN.MONERO);

  return {
    mnemonic,
    birthdayUnix: decodeBirthday(birthday),
    spendSecretKey,
  };
}

/**
 * Decode a 16-word English Monero polyseed.
 * Throws GrayError on invalid mnemonic.
 */
export function decodePolyseed(
  mnemonic: string,
  coin: PolyseedCoin = POLYSEED_COIN.MONERO,
): PolyseedDecoded {
  // Parse words
  const words = mnemonic.toLowerCase().trim().split(/\s+/).filter((w) => w.length > 0);

  if (words.length !== POLYSEED_NUM_WORDS) {
    throw new GrayError({
      code: "invalid_argument",
      message: `Polyseed requires ${POLYSEED_NUM_WORDS} words, got ${words.length}`,
    });
  }

  // Decode to coefficients
  const coefficients = mnemonicToIndices(mnemonic);

  // Check for unknown words
  const unknownIdx = coefficients.findIndex((c) => c < 0);
  if (unknownIdx >= 0) {
    throw new GrayError({
      code: "invalid_argument",
      message: `Unknown word in polyseed: "${words[unknownIdx]}"`,
    });
  }

  // Apply coin finalization (undo it for decoding)
  finalize(coefficients, coin);

  // Verify checksum
  if (!verifyChecksum(coefficients)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Invalid polyseed checksum",
    });
  }

  // Decode polynomial to data
  const data = coefficientsToData(coefficients);

  // Validate features
  if (!areFeaturesSupported(data.features)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Polyseed has unsupported features",
    });
  }

  // Check if encrypted (not supported in v1)
  if (isEncrypted(data.features)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Encrypted polyseed is not supported",
    });
  }

  // Generate spend key
  const spendSecretKey = generateKey(data, coin);

  // Normalize mnemonic
  const normalizedMnemonic = words.join(" ");

  return {
    mnemonic: normalizedMnemonic,
    birthdayUnix: decodeBirthday(data.birthday),
    spendSecretKey,
  };
}
