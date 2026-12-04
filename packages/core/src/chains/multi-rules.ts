/**
 * Global multi vs single rules — apply to every chain.
 * NFT is never multi regardless of chain.
 */
export const MULTI_RULES = {
  portfolio: true,
  /** Activity is per-chain (cursor pagination). No multi fan-out — use GET /v1/activity. */
  activity: false,
  defi: true,
  /** NFT reads are per-network and expensive — never parallel fan-out */
  nfts: false,
  prepare: false,
  broadcast: false,
  gas: false,
  /** Swap is a from/to pair, not a balance fan-out */
  swap: false,
} as const;

export type MultiCapability = keyof typeof MULTI_RULES;

export function isMultiAllowed(capability: MultiCapability): boolean {
  return MULTI_RULES[capability];
}
