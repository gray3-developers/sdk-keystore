import type { WalletAccount } from "./types.js";
import { phraseArgs, type KeyVault } from "./vault.js";
import { deriveFromSeed } from "./derive/derive.js";

/** Private key bytes for an account row (imported key, else HD-derived). */
export function resolvePrivateKey(
  vault: KeyVault,
  account: WalletAccount,
): Uint8Array {
  if (vault.hasImportedKey(account.id)) {
    return vault.getImportedKey(account.id);
  }
  return deriveFromSeed({
    seed: vault.getSeed(),
    chainId: account.chainId,
    index: account.index,
    path: account.path,
    ...phraseArgs(vault, account.chainId),
  }).privateKey;
}
