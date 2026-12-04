import { GrayError } from "@gray3/core";
import * as bip39 from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import {
  WORD_COUNT_TO_STRENGTH,
  type MnemonicStrength,
} from "./types.js";

export function strengthFromWordCount(
  wordCount: 12 | 15 | 18 | 21 | 24,
): MnemonicStrength {
  return WORD_COUNT_TO_STRENGTH[wordCount];
}

export function generateMnemonic(strength: MnemonicStrength = 128): string {
  return bip39.generateMnemonic(wordlist, strength);
}

/** Optional 2nd arg is BIP-39 extension passphrase (“25th word”). */
export function mnemonicToSeed(
  mnemonic: string,
  bip39Passphrase = "",
): Uint8Array {
  const normalized = mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
  if (!bip39.validateMnemonic(normalized, wordlist)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Invalid BIP-39 mnemonic",
    });
  }
  return bip39.mnemonicToSeedSync(normalized, bip39Passphrase);
}

export function validateMnemonic(mnemonic: string): boolean {
  const normalized = mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
  return bip39.validateMnemonic(normalized, wordlist);
}
