import {
  GRAY_CHAIN_IDS,
  GrayError,
  isGrayChainId,
  type ChainFamily,
  type GrayChainId,
} from "@gray3/core";

const FAMILIES = new Set<ChainFamily>([
  "evm",
  "solana",
  "sui",
  "aptos",
  "tron",
  "utxo",
  "movement",
  "near",
  "stellar",
  "hedera",
  "gram",
  "polkadot",
  "bittensor",
  "cosmos",
  "algorand",
  "kaspa",
  "filecoin",
  "vechain",
  "stacks",
  "cardano",
  "xrpl",
  "monero",
]);

export function isChainFamily(value: string): value is ChainFamily {
  return FAMILIES.has(value as ChainFamily);
}

/**
 * Resolve the client's supported chains.
 * - omit / empty → every Gray chain id
 * - otherwise → those ids only (deduped, validated)
 */
export function resolveWalletChains(
  chains?: readonly GrayChainId[],
): GrayChainId[] {
  if (!chains?.length) return [...GRAY_CHAIN_IDS];

  const out: GrayChainId[] = [];
  const seen = new Set<GrayChainId>();
  for (const id of chains) {
    if (!isGrayChainId(id)) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Unknown chain id: ${String(id)}`,
      });
    }
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(id);
  }
  if (!out.length) {
    throw new GrayError({
      code: "invalid_argument",
      message: "chains must include at least one Gray chain id",
    });
  }
  return out;
}
