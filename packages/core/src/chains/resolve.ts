import { GrayError } from "../errors/gray-error.js";
import { CHAIN_ENTRIES } from "./data/entries.js";
import type { ChainEntry } from "./types.js";

export type GrayChainId = (typeof CHAIN_ENTRIES)[number]["id"];

const BY_ID = new Map<string, ChainEntry>(
  CHAIN_ENTRIES.map((entry) => [entry.id, entry]),
);

export const GRAY_CHAIN_IDS: readonly GrayChainId[] = CHAIN_ENTRIES.map(
  (e) => e.id as GrayChainId,
);

export function isGrayChainId(value: string): value is GrayChainId {
  return BY_ID.has(value);
}

export function getChain(id: string): ChainEntry | undefined {
  return BY_ID.get(id);
}

export function requireChain(id: string): ChainEntry {
  const entry = BY_ID.get(id);
  if (!entry) {
    throw new GrayError({
      code: "invalid_argument",
      message: `Unknown Gray chain id: ${id}`,
    });
  }
  return entry;
}

export function listChains(): readonly ChainEntry[] {
  return CHAIN_ENTRIES;
}

export function listChainsByFamily(
  family: ChainEntry["family"],
): readonly ChainEntry[] {
  return CHAIN_ENTRIES.filter((e) => e.family === family);
}

/** Chains where portfolio / activity can use OKX (primary or only). */
export function listOkxPortfolioChains(): readonly ChainEntry[] {
  return CHAIN_ENTRIES.filter(
    (e) => e.portfolio === "okx_then_alchemy" || e.portfolio === "okx",
  );
}

/** Alchemy multi fan-out allowlist (when OKX misses). */
export function listMultiAlchemyPopular(): readonly ChainEntry[] {
  return CHAIN_ENTRIES.filter((e) => e.multiAlchemyPopular);
}

export function supportsNft(id: string): boolean {
  const e = BY_ID.get(id);
  return e?.nfts === "alchemy" || e?.nfts === "alchemy_partial";
}

export function supportsDefi(id: string): boolean {
  return BY_ID.get(id)?.defi === "okx";
}

export function supportsSwap(id: string): boolean {
  return BY_ID.get(id)?.swap === "lifi";
}
