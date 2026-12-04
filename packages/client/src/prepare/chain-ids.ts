import {
  CHAIN_ENTRIES,
  NUMERIC_CHAIN_IDS,
  getChain,
  type CustomChainRegistry,
  type GrayChainId,
} from "@gray3/core";

/**
 * Gray chain id → numeric EVM chain id (EIP-155), mainnets and testnets.
 * Derived from `@gray3/core` `NUMERIC_CHAIN_IDS` (single source of truth),
 * restricted to `family: "evm"` catalog entries.
 */
export const GRAY_TO_EVM_CHAIN_ID: Partial<Record<GrayChainId, number>> =
  Object.freeze(
    Object.fromEntries(
      CHAIN_ENTRIES.filter((e) => e.family === "evm")
        .map((e) => [e.id, NUMERIC_CHAIN_IDS[e.id as GrayChainId]] as const)
        .filter(([, n]) => typeof n === "number"),
    ) as Partial<Record<GrayChainId, number>>,
  );

/**
 * Numeric EVM chain id for signing / EIP-155. `undefined` for non-EVM chains.
 *
 * @example getEvmChainId("ethereum") // 1
 * @example getEvmChainId("ethereum-sepolia") // 11155111
 */
export function getEvmChainId(grayChainId: GrayChainId): number | undefined {
  if (getChain(grayChainId)?.family !== "evm") return undefined;
  return NUMERIC_CHAIN_IDS[grayChainId];
}

/**
 * Numeric EVM chain id for a Gray chain id, falling back to the custom chain registry.
 */
export function resolveEvmChainId(
  chainId: string,
  customRegistry?: CustomChainRegistry,
): number | undefined {
  const gray = getEvmChainId(chainId as GrayChainId);
  if (gray !== undefined) return gray;
  return customRegistry?.getEvmChainId(chainId);
}
