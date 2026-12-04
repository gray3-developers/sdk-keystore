/**
 * Polyseed constants.
 *
 * License: Apache-2.0 / MIT
 * Source: https://github.com/tevador/polyseed
 *         https://github.com/cake-tech/polyseed_dart
 */

/** Number of words in a polyseed mnemonic */
export const POLYSEED_NUM_WORDS = 16;

/** Number of words in a legacy Monero mnemonic */
export const LEGACY_MONERO_NUM_WORDS = 25;

/** Bits per word (11 bits = 2048 words) */
export const WORD_BITS = 11;

/** Size of the wordlist (2^11) */
export const GF_SIZE = 1 << WORD_BITS;

/** Bit mask for 11-bit values */
export const GF_BIT_MASK = GF_SIZE - 1;

/** Number of check digits (first word) */
export const NUM_CHECK_DIGITS = 1;

/** Data words = total - check digits */
export const DATA_WORDS = POLYSEED_NUM_WORDS - NUM_CHECK_DIGITS;

/** Bits of secret stored per data word */
export const SHARE_BITS = 10;

/** Total secret bits */
export const SECRET_BITS = 150;

/** Secret buffer size in bytes (ceil(150/8)) */
export const SECRET_SIZE = 19;

/** Birthday epoch: 1st November 2021 12:00 UTC */
export const BIRTHDAY_EPOCH = 1635768000;

/** Time step for birthday encoding (~1/12 of Gregorian year in seconds) */
export const BIRTHDAY_TIME_STEP = 2629746;

/** Number of bits for birthday field */
export const BIRTHDAY_BITS = 10;

/** Bit mask for birthday */
export const BIRTHDAY_BIT_MASK = (1 << BIRTHDAY_BITS) - 1;

/** Number of bits for features field */
export const FEATURE_BITS = 5;

/** Bit mask for features */
export const FEATURES_BIT_MASK = (1 << FEATURE_BITS) - 1;

/** Encrypted bit mask in features */
export const ENCRYPTED_BIT_MASK = 16;

/** Clear mask for last byte of secret (2 unused bits) */
export const SECRET_CLEAR_MASK = 0b00111111; // ~(((1 << 2) - 1) << 6)

/** Polyseed coins (index used in key derivation salt) */
export const POLYSEED_COIN = {
  MONERO: 0,
  AEON: 1,
  WOWNERO: 2,
} as const;

export type PolyseedCoin = (typeof POLYSEED_COIN)[keyof typeof POLYSEED_COIN];

/** PBKDF2 iterations for key derivation */
export const PBKDF2_ITERATIONS = 10000;

/** Key size for spend secret key */
export const KEY_SIZE = 32;
