import { GrayError } from "@gray3/core";
import { bytesToHex } from "../util.js";
import { formatTonAddress, parseTonAddress, tonWalletAccountId } from "./ton-address.js";

/**
 * TON wallet contract versions Gray supports for `gram`.
 * Same private key → different addresses (contract hash differs).
 */
export type GramWalletVersion = "w5" | "v4r2";

/** Default receive / HD address version (Tonkeeper / TON docs recommend W5). */
export const DEFAULT_GRAM_WALLET_VERSION: GramWalletVersion = "w5";

export type GramWalletAddresses = {
  /** Wallet V5R1 bounceable (EQ…) — Gray default. */
  w5: string;
  /** Wallet V4R2 bounceable (EQ…). */
  v4r2: string;
  /** Non-bounceable UQ… forms (common in receive UIs). */
  w5NonBounceable: string;
  v4r2NonBounceable: string;
  default: GramWalletVersion;
};

function friendly(version: GramWalletVersion, publicKey: Uint8Array, bounceable: boolean): string {
  return formatTonAddress({ workchain: 0, hash: tonWalletAccountId(version, publicKey), bounceable });
}

/** Bounceable EQ… address for a wallet version. */
export function gramAddressForVersion(
  publicKey: Uint8Array,
  version: GramWalletVersion = DEFAULT_GRAM_WALLET_VERSION,
): string {
  return friendly(version, publicKey, true);
}

/** Both W5 + V4R2 addresses from one public key (for a receive-address picker). */
export function gramWalletAddresses(publicKey: Uint8Array): GramWalletAddresses {
  return {
    w5: friendly("w5", publicKey, true),
    v4r2: friendly("v4r2", publicKey, true),
    w5NonBounceable: friendly("w5", publicKey, false),
    v4r2NonBounceable: friendly("v4r2", publicKey, false),
    default: DEFAULT_GRAM_WALLET_VERSION,
  };
}

/** Bounceable EQ… → non-bounceable UQ… (same account). */
export function toNonBounceable(address: string): string {
  const a = parseTonAddress(address);
  return formatTonAddress({ ...a, bounceable: false });
}

/**
 * Resolve which contract version owns `address` for this public key.
 * Compares bounceable and non-bounceable forms.
 */
export function matchGramWalletVersion(
  publicKey: Uint8Array,
  address: string,
): GramWalletVersion | undefined {
  let target;
  try {
    target = parseTonAddress(address);
  } catch {
    return undefined;
  }
  if (target.workchain !== 0) return undefined;
  const hash = bytesToHex(target.hash);
  if (bytesToHex(tonWalletAccountId("w5", publicKey)) === hash) return "w5";
  if (bytesToHex(tonWalletAccountId("v4r2", publicKey)) === hash) return "v4r2";
  return undefined;
}

export function requireGramWalletVersion(
  publicKey: Uint8Array,
  address: string,
  hint?: string,
): GramWalletVersion {
  const hinted =
    hint === "w5" || hint === "v4r2" ? (hint as GramWalletVersion) : undefined;
  const matched = matchGramWalletVersion(publicKey, address);
  if (hinted && matched && matched !== hinted) {
    throw new GrayError({
      code: "invalid_argument",
      message: `Gram walletVersion hint ${hinted} does not match from address (is ${matched})`,
    });
  }
  if (matched) return matched;
  throw new GrayError({
    code: "invalid_argument",
    message:
      "Gram from address is neither W5 nor V4R2 for this key — check wallet version",
  });
}
