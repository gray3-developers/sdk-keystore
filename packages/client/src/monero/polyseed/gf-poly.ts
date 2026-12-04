/**
 * GF(2^11) polynomial operations for polyseed checksum.
 *
 * License: Apache-2.0 / MIT
 * Source: https://github.com/tevador/polyseed
 *         https://github.com/cake-tech/polyseed_dart
 */

import {
  POLYSEED_NUM_WORDS,
  NUM_CHECK_DIGITS,
  DATA_WORDS,
  SHARE_BITS,
  SECRET_BITS,
  SECRET_SIZE,
  GF_BIT_MASK,
  BIRTHDAY_BITS,
  BIRTHDAY_BIT_MASK,
  FEATURE_BITS,
  SECRET_CLEAR_MASK,
} from "./constants.js";

const CHAR_BIT = 8;

/** Multiplication by 2 table for GF(2^11) */
const MUL2_TABLE = [5, 7, 1, 3, 13, 15, 9, 11];

/** Multiply element by 2 in GF(2^11) */
function elemMul2(x: number): number {
  if (x < 1024) return 2 * x;
  return (MUL2_TABLE[x % 8] ?? 0) + 16 * Math.floor((x - 1024) / 8);
}

/** Polyseed internal data structure */
export interface PolyseedData {
  birthday: number;
  features: number;
  secret: Uint8Array;
  checksum: number;
}

/**
 * Create PolyseedData from coefficients (polynomial evaluation).
 * Decodes the 16 word coefficients back to birthday/features/secret.
 */
export function coefficientsToData(coefficients: number[]): PolyseedData {
  const secret = new Uint8Array(32); // larger buffer, only use first SECRET_SIZE
  const checksum = coefficients[0] ?? 0;

  let extraVal = 0;
  let extraBits = 0;

  let wordBits = 0;
  let wordVal = 0;

  let secretIdx = 0;
  let secretBits = 0;
  let seedBits = 0;

  for (let i = NUM_CHECK_DIGITS; i < POLYSEED_NUM_WORDS; i++) {
    wordVal = coefficients[i] ?? 0;

    // Extract the extra bit (LSB)
    extraVal <<= 1;
    extraVal |= wordVal & 1;
    wordVal >>= 1;
    wordBits = SHARE_BITS; // 10 bits of secret per word
    extraBits++;

    // Pack secret bits
    while (wordBits > 0) {
      if (secretBits === CHAR_BIT) {
        secretIdx++;
        seedBits += secretBits;
        secretBits = 0;
      }

      const chunkBits = Math.min(wordBits, CHAR_BIT - secretBits);
      wordBits -= chunkBits;
      const chunkMask = (1 << chunkBits) - 1;
      if (chunkBits < CHAR_BIT) {
        secret[secretIdx]! <<= chunkBits;
      }
      secret[secretIdx]! |= (wordVal >> wordBits) & chunkMask;
      secretBits += chunkBits;
    }
  }

  seedBits += secretBits;

  // Validate bit counts
  if (seedBits !== SECRET_BITS) {
    throw new Error(`Invalid seed bits: expected ${SECRET_BITS}, got ${seedBits}`);
  }
  if (extraBits !== FEATURE_BITS + BIRTHDAY_BITS) {
    throw new Error(`Invalid extra bits: expected ${FEATURE_BITS + BIRTHDAY_BITS}, got ${extraBits}`);
  }

  return {
    birthday: extraVal & BIRTHDAY_BIT_MASK,
    features: extraVal >> BIRTHDAY_BITS,
    secret: secret.slice(0, SECRET_SIZE),
    checksum,
  };
}

/**
 * Create polynomial coefficients from PolyseedData.
 * Encodes birthday/features/secret into 16 word coefficients.
 */
export function dataToCoefficients(
  data: PolyseedData,
  existingChecksum?: number,
): number[] {
  const coefficients = new Array<number>(POLYSEED_NUM_WORDS).fill(0);
  if (existingChecksum !== undefined) {
    coefficients[0] = existingChecksum;
  }

  const extraVal = (data.features << BIRTHDAY_BITS) | data.birthday;
  let extraBits = FEATURE_BITS + BIRTHDAY_BITS;

  let secretIdx = 0;
  let secretVal = data.secret[secretIdx] ?? 0;
  let secretBits = CHAR_BIT;
  let seedRemBits = SECRET_BITS - CHAR_BIT;

  for (let i = 0; i < DATA_WORDS; i++) {
    let wordBits = 0;
    let wordVal = 0;

    while (wordBits < SHARE_BITS) {
      if (secretBits === 0) {
        secretIdx++;
        secretBits = Math.min(seedRemBits, CHAR_BIT);
        secretVal = data.secret[secretIdx] ?? 0;
        seedRemBits -= secretBits;
      }

      const chunkBits = Math.min(secretBits, SHARE_BITS - wordBits);
      secretBits -= chunkBits;
      wordBits += chunkBits;
      wordVal <<= chunkBits;
      wordVal |= (secretVal >> secretBits) & ((1 << chunkBits) - 1);
    }

    wordVal <<= 1;
    extraBits--;
    wordVal |= (extraVal >> extraBits) & 1;
    coefficients[NUM_CHECK_DIGITS + i] = wordVal;
  }

  return coefficients;
}

/**
 * Evaluate polynomial at x=2 (used for checksum calculation).
 * Returns 0 if checksum is valid.
 */
export function evalPolynomial(coefficients: number[]): number {
  let result = coefficients[POLYSEED_NUM_WORDS - 1] ?? 0;
  for (let i = POLYSEED_NUM_WORDS - 2; i >= 0; i--) {
    result = elemMul2(result) ^ (coefficients[i] ?? 0);
  }
  return result;
}

/**
 * Calculate and set the checksum (coefficient 0).
 */
export function encodeChecksum(coefficients: number[]): void {
  coefficients[0] = evalPolynomial(coefficients);
}

/**
 * Verify checksum is valid (eval returns 0).
 */
export function verifyChecksum(coefficients: number[]): boolean {
  return evalPolynomial(coefficients) === 0;
}

/**
 * Apply coin finalization (XOR coin index with first data word).
 */
export function finalize(coefficients: number[], coinIndex: number): void {
  coefficients[NUM_CHECK_DIGITS] = (coefficients[NUM_CHECK_DIGITS] ?? 0) ^ coinIndex;
}

/**
 * Create a valid PolyseedData with computed checksum.
 */
export function createPolyseedData(
  secret: Uint8Array,
  birthday: number,
  features: number,
): PolyseedData {
  // Ensure last byte is properly masked
  const maskedSecret = new Uint8Array(SECRET_SIZE);
  maskedSecret.set(secret.subarray(0, SECRET_SIZE));
  const lastByte = maskedSecret[SECRET_SIZE - 1] ?? 0;
  maskedSecret[SECRET_SIZE - 1] = lastByte & SECRET_CLEAR_MASK;

  const data: PolyseedData = {
    birthday,
    features,
    secret: maskedSecret,
    checksum: 0,
  };

  // Encode to polynomial and compute checksum
  const poly = dataToCoefficients(data);
  encodeChecksum(poly);
  data.checksum = poly[0] ?? 0;

  return data;
}
