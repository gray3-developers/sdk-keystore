import {
  listChains,
  listChainsByFamily,
  type ChainFamily,
  type GrayChainId,
} from "@gray3/core";
import { validateAddress } from "./address.js";
import { deriveFromPrivateKey } from "./derive/derive.js";
import { isChainFamily } from "./wallet-chains.js";
import { hexToBytes } from "./util.js";

export type DetectedAddressMatch = {
  family: ChainFamily;
  /**
   * Chains in this family where the address validates.
   * Preferred chain is first (e.g. bc1 → bitcoin, ltc1 → litecoin).
   */
  chainIds: GrayChainId[];
};

export type DetectAddressResult = {
  address: string;
  /** Canonical form for the preferred match (checksum / lowercased hex / …). */
  normalized?: string;
  /**
   * Empty if format matched nothing.
   * Order matters: matches[0] is preferred family; matches[0].chainIds[0] preferred chain.
   */
  matches: DetectedAddressMatch[];
};

export type DetectedPrivateKeyCandidate = {
  family: ChainFamily;
  /**
   * Chains this key maps to for this family.
   * Order matters: chainIds[0] is the representative (evm → ethereum; utxo → that coin).
   */
  chainIds: GrayChainId[];
  address: string;
};

export type DetectPrivateKeyResult = {
  /** Same 32-byte key can serve multiple families — user must pick. */
  candidates: DetectedPrivateKeyCandidate[];
};

/**
 * Guess family / chain(s) from an address format (for import UI / display).
 * Prefer via order: `matches[0].family`, `matches[0].chainIds[0]`.
 * Pass `chains` (client init allowlist) to only consider those networks.
 *
 * Monero addresses detect as `family: "monero"` but **watch-only is unsupported**
 * (needs view-key sync) — do not call `wallets.watch` for Monero.
 *
 * @example
 * detectAddress("0xabc…")   // matches[0].family === "evm"
 * detectAddress("T…")       // matches[0].chainIds[0] === "tron"
 * detectAddress("ltc1q…")   // matches[0].chainIds[0] === "litecoin"
 */
export function detectAddress(
  address: string,
  options?: { chains?: readonly GrayChainId[] },
): DetectAddressResult {
  const trimmed = address.trim();
  const matches: DetectedAddressMatch[] = [];
  const normalizedByFamily = new Map<ChainFamily, string>();
  const allow =
    options?.chains?.length ? new Set(options.chains) : null;

  const families = new Set<ChainFamily>();
  for (const c of listChains()) {
    if (allow && !allow.has(c.id as GrayChainId)) continue;
    families.add(c.family);
  }

  for (const family of families) {
    const chainIds: GrayChainId[] = [];
    let normalized: string | undefined;
    for (const entry of listChainsByFamily(family)) {
      const id = entry.id as GrayChainId;
      if (allow && !allow.has(id)) continue;
      const check = validateAddress({ chainId: id, address: trimmed });
      if (check.valid) {
        chainIds.push(id);
        if (!normalized && check.normalized) normalized = check.normalized;
      }
    }
    if (chainIds.length) {
      matches.push({ family, chainIds });
      if (normalized) normalizedByFamily.set(family, normalized);
    }
  }

  const preferred = preferAddressFamily(matches);
  if (preferred && matches[0]?.family !== preferred.family) {
    const rest = matches.filter((m) => m.family !== preferred.family);
    matches.length = 0;
    matches.push(preferred, ...rest);
  }

  // Prefer a specific UTXO coin first when the prefix pins it (bc1 / ltc1 / …).
  const head = matches[0];
  if (head?.family === "utxo" && head.chainIds.length > 1) {
    const pinned = pinUtxoChain(trimmed, head.chainIds);
    if (pinned && head.chainIds[0] !== pinned) {
      head.chainIds = [
        pinned,
        ...head.chainIds.filter((id) => id !== pinned),
      ];
    }
  }

  const result: DetectAddressResult = {
    address: trimmed,
    matches,
  };

  if (preferred) {
    const n = normalizedByFamily.get(preferred.family);
    if (n) result.normalized = n;
  }

  return result;
}

/**
 * Derive candidate addresses for a raw 32-byte key across families.
 * A private key is **not** unique to one chain — UI should let the user pick.
 * Pass `chains` (client init allowlist) to only consider those networks.
 *
 * Monero: treat the hex as the **spend** key only (view is derived). Same as
 * `importPrivateKey({ privateKey, family: "monero", chainId: "monero" })`.
 *
 * @example
 * const { candidates } = detectPrivateKey("0x…");
 * // pick family: "evm" → importPrivateKey({ privateKey, family: "evm" })
 * // pick family: "monero" → importPrivateKey({ privateKey, family: "monero", chainId: "monero" })
 */
export function detectPrivateKey(
  privateKey: string,
  options?: { chains?: readonly GrayChainId[] },
): DetectPrivateKeyResult {
  const raw = hexToBytes(privateKey);
  if (raw.length !== 32) {
    return { candidates: [] };
  }

  const allow =
    options?.chains?.length ? new Set(options.chains) : null;
  const candidates: DetectedPrivateKeyCandidate[] = [];
  const families: ChainFamily[] = [
    "evm",
    "tron",
    "solana",
    "sui",
    "aptos",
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
    "utxo",
  ];

  for (const family of families) {
    if (!isChainFamily(family)) continue;
    let entries = listChainsByFamily(family);
    if (allow) entries = entries.filter((e) => allow.has(e.id as GrayChainId));
    if (!entries.length) continue;

    if (family === "utxo") {
      const chainIds = entries.map((e) => e.id as GrayChainId);
      for (const id of chainIds) {
        const d = deriveFromPrivateKey({ privateKey, chainId: id });
        candidates.push({
          family: "utxo",
          chainIds: [id],
          address: d.address,
        });
      }
      continue;
    }

    if (family === "evm") {
      const chainIds = entries.map((e) => e.id as GrayChainId);
      const ordered = chainIds.includes("ethereum")
        ? ["ethereum" as GrayChainId, ...chainIds.filter((id) => id !== "ethereum")]
        : chainIds;
      const d = deriveFromPrivateKey({ privateKey, chainId: ordered[0]! });
      candidates.push({
        family: "evm",
        chainIds: ordered,
        address: d.address,
      });
      continue;
    }

    const chainId = entries[0]!.id as GrayChainId;
    const d = deriveFromPrivateKey({ privateKey, chainId });
    candidates.push({
      family,
      chainIds: [chainId],
      address: d.address,
    });
  }

  return { candidates };
}

function preferAddressFamily(
  matches: DetectedAddressMatch[],
): DetectedAddressMatch | undefined {
  if (!matches.length) return undefined;
  if (matches.length === 1) return matches[0];

  const tron = matches.find((m) => m.family === "tron");
  if (tron) return tron;

  const stellar = matches.find((m) => m.family === "stellar");
  if (stellar) return stellar;

  const solana = matches.find((m) => m.family === "solana");
  const utxo = matches.find((m) => m.family === "utxo");
  if (solana && !utxo) return solana;
  if (utxo && !solana) return utxo;

  // 0x40 hex → prefer evm over move
  const evm = matches.find((m) => m.family === "evm");
  if (evm) return evm;

  return matches[0];
}

function pinUtxoChain(
  address: string,
  chainIds: GrayChainId[],
): GrayChainId | undefined {
  const a = address.toLowerCase();
  if (a.startsWith("bc1") && chainIds.includes("bitcoin")) return "bitcoin";
  if (a.startsWith("ltc1") && chainIds.includes("litecoin")) return "litecoin";
  if (a.startsWith("bitcoincash:") && chainIds.includes("bitcoincash")) {
    return "bitcoincash";
  }
  if (a.startsWith("ecash:") && chainIds.includes("ecash")) {
    return "ecash";
  }
  if (chainIds.length === 1) return chainIds[0];
  return undefined;
}
