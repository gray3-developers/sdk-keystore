import { listChains, type GrayChainId } from "./resolve.js";
import { getTestnetSibling } from "./testnets.js";

/**
 * Default plan allowlists — subsets of the catalog.
 * Admin may edit seeded `plans.chainIds` in Mongo later; these are bootstrap defaults.
 *
 * Free    = popular EVMs + Solana + Bitcoin (+ matching testnets)
 * Starter = full catalog minus Monero, Algorand, Bittensor, Stellar, Hedera
 * Pro     = entire catalog
 */

const FREE_MAINNET_IDS = [
  "ethereum",
  "bnb",
  "polygon",
  "base",
  "arbitrum",
  "optimism",
  "avalanche",
  "linea",
  "scroll",
  "zksync",
  "blast",
  "mantle",
  "solana",
  "bitcoin",
] as const satisfies readonly GrayChainId[];

/** Chains excluded from Starter (Pro-only). */
export const STARTER_EXCLUDED_CHAIN_IDS = [
  "monero",
  "algorand",
  "bittensor",
  "stellar",
  "hedera",
] as const satisfies readonly GrayChainId[];

const STARTER_EXCLUDED = new Set<string>(STARTER_EXCLUDED_CHAIN_IDS);

/** Add testnet siblings for any mainnet chains in the list. */
function withTestnets(mainnetIds: readonly GrayChainId[]): GrayChainId[] {
  const result: GrayChainId[] = [...mainnetIds];
  for (const id of mainnetIds) {
    const testnet = getTestnetSibling(id);
    if (testnet) result.push(testnet);
  }
  return result;
}

function starterAllowlist(): GrayChainId[] {
  return listChains()
    .map((c) => c.id as GrayChainId)
    .filter((id) => !STARTER_EXCLUDED.has(id));
}

export const PLAN_CHAIN_ALLOWLISTS = {
  free: withTestnets(FREE_MAINNET_IDS),
  starter: starterAllowlist(),
  /** All catalog ids (mainnets + testnets) */
  pro: listChains().map((c) => c.id) as GrayChainId[],
} as const;

export type PlanTierId = keyof typeof PLAN_CHAIN_ALLOWLISTS;
