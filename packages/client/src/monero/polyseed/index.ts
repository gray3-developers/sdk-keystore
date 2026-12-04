/**
 * Monero Polyseed module - 16-word Monero seed format.
 *
 * License: Apache-2.0 / MIT
 * Attribution:
 *   - tevador/polyseed: https://github.com/tevador/polyseed
 *   - cake-tech/polyseed_dart: https://github.com/cake-tech/polyseed_dart
 *
 * @module
 */

export {
  detectMoneroSeedType,
  isPolyseedMnemonic,
  createPolyseed,
  decodePolyseed,
  type MoneroSeedType,
  type PolyseedDecoded,
  type CreatePolyseedOptions,
} from "./polyseed.js";

export {
  POLYSEED_NUM_WORDS,
  LEGACY_MONERO_NUM_WORDS,
  POLYSEED_COIN,
  type PolyseedCoin,
} from "./constants.js";

export { ENGLISH_WORDLIST } from "./wordlist.js";
