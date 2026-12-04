import { CHAIN_ENTRIES } from "./data/entries.js";
import type { GrayChainId } from "./resolve.js";
import { isGrayChainId } from "./resolve.js";

/**
 * All testnet Gray chain IDs — separate catalog entries (not network=testnet).
 * These have their own chain id (e.g. `ethereum-sepolia`, not `ethereum` + `network: "testnet"`).
 */
export const TESTNET_CHAIN_IDS = CHAIN_ENTRIES.filter((e) => e.isTestnet).map(
  (e) => e.id,
) as readonly GrayChainId[];

const TESTNET_SET = new Set<string>(TESTNET_CHAIN_IDS);

/**
 * Check if a chain id is a testnet (separate testnet chain, not mainnet).
 * @example isTestnetChain("ethereum-sepolia") // true
 * @example isTestnetChain("ethereum") // false
 */
export function isTestnetChain(chainId: string): boolean {
  return TESTNET_SET.has(chainId);
}

/**
 * Map of testnet chain id → mainnet sibling id.
 * @example getMainnetSibling("ethereum-sepolia") // "ethereum"
 */
const MAINNET_SIBLINGS = new Map<string, GrayChainId>(
  CHAIN_ENTRIES.filter((e) => e.isTestnet && e.mainnetId).map((e) => [
    e.id,
    e.mainnetId as GrayChainId,
  ]),
);

/**
 * Get the mainnet sibling for a testnet chain id.
 * Returns the chain id itself if it's already a mainnet chain.
 */
export function getMainnetSibling(chainId: string): GrayChainId | undefined {
  if (!isGrayChainId(chainId)) return undefined;
  return MAINNET_SIBLINGS.get(chainId) ?? (chainId as GrayChainId);
}

/**
 * Map of mainnet chain id → testnet sibling id (first one if multiple).
 */
const TESTNET_BY_MAINNET = new Map<string, GrayChainId>(
  CHAIN_ENTRIES.filter((e) => e.isTestnet && e.mainnetId).map((e) => [
    e.mainnetId!,
    e.id as GrayChainId,
  ]),
);

/**
 * Get the primary testnet for a mainnet chain id.
 * Returns undefined if the mainnet has no testnet sibling.
 */
export function getTestnetSibling(
  mainnetChainId: string,
): GrayChainId | undefined {
  return TESTNET_BY_MAINNET.get(mainnetChainId);
}
