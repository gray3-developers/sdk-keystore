import {
  GrayError,
  requireChain,
  type ChainFamily,
  type GrayChainId,
} from "@gray3/core";
import type {
  GrayStorage,
  GrayWalletKind,
  GrayWalletSnapshot,
} from "./storage.js";
import { normalizeAddress } from "./address.js";
import { chainsForFamilyImport, deriveChainIdForFamily } from "./account.js";
import type { Wallet } from "./wallet.js";
import type { MoneroWallet } from "./monero-wallet.js";
import { sha256 } from "@noble/hashes/sha256";
import { hexToBytes, timingSafeEqualBytes } from "./util.js";
import { deriveFromPrivateKey } from "./derive/derive.js";

/** In-memory wallet (BIP-39 HD or native Monero). */
export type OpenedWallet = Wallet | MoneroWallet;

/** Existing wallet that already holds this material. */
export type WalletDuplicate = {
  id: string;
  label: string;
  kind: GrayWalletKind;
  /** Chains where it already exists (empty for mnemonic-only match). */
  chains: GrayChainId[];
};

/** One address row hit from {@link searchAddressesInSnapshots}. */
export type AddressMatch = {
  id: string;
  label: string;
  kind: GrayWalletKind;
  chainId: GrayChainId;
  /** Stored receive address that matched the query. */
  address: string;
};

export function normalizeMnemonic(mnemonic: string): string {
  return mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
}

/** Fixed-length digest so secret comparison does not leak via early exit. */
function mnemonicDigest(mnemonic: string): Uint8Array {
  return sha256(new TextEncoder().encode(normalizeMnemonic(mnemonic)));
}

export function normalizePrivateKeyHex(privateKey: string): string {
  const raw = hexToBytes(privateKey);
  return (
    "0x" +
    Array.from(raw, (b) => b.toString(16).padStart(2, "0")).join("")
  );
}

export function throwDuplicate(kind: string, hit: WalletDuplicate): never {
  const chainPart =
    hit.chains.length > 0 ? ` on ${hit.chains.join(", ")}` : "";
  throw new GrayError({
    code: "conflict",
    message: `${kind} already imported as wallet "${hit.label}" (${hit.id})${chainPart}`,
  });
}

/**
 * How import / watch / addAccount treat duplicates.
 *
 * - `"strict"` (default) — block same mnemonic/seed, same private key, same address
 * - `"address"` — allow same BIP-39 phrase again (different paths OK); still block
 *   overlapping receive addresses (PK / watch / keystore / addAccount collisions)
 * - `"none"` — no automatic duplicate checks
 */
export type DuplicatePolicy = "strict" | "address" | "none";

/** Any address on `candidate` already present on another snapshot? */
export function findSnapshotAddressConflicts(
  snapshots: GrayWalletSnapshot[],
  candidate: GrayWalletSnapshot,
): WalletDuplicate | null {
  const others = snapshots.filter((s) => s.id !== candidate.id);
  for (const row of candidate.chains) {
    const hit = findAddressInSnapshots(others, row.address, [row.chainId]);
    if (hit) return hit;
  }
  return null;
}

/** Load snapshots from memory + storage (memory wins on same id). */
export async function loadWalletSnapshots(input: {
  storage: GrayStorage | null;
  memory: Map<string, OpenedWallet>;
}): Promise<GrayWalletSnapshot[]> {
  const byId = new Map<string, GrayWalletSnapshot>();

  for (const w of input.memory.values()) {
    byId.set(w.id, w.toSnapshot());
  }

  if (input.storage) {
    const list = await input.storage.listWallets();
    for (const meta of list) {
      if (byId.has(meta.id)) continue;
      const snap = await input.storage.getWallet(meta.id);
      if (snap) byId.set(snap.id, snap);
    }
  }

  return [...byId.values()];
}

/** All wallets whose secret mnemonic matches (exact, normalized). */
export function findMnemonicsInSnapshots(
  snapshots: GrayWalletSnapshot[],
  mnemonic: string,
): WalletDuplicate[] {
  const want = mnemonicDigest(mnemonic);
  const out: WalletDuplicate[] = [];
  for (const s of snapshots) {
    if (
      s.secret.kind !== "mnemonic" &&
      s.secret.kind !== "native_monero"
    ) {
      continue;
    }
    if (!timingSafeEqualBytes(mnemonicDigest(s.secret.mnemonic), want)) {
      continue;
    }
    out.push({
      id: s.id,
      label: s.label,
      kind: s.kind,
      chains: [],
    });
  }
  return out;
}

/** First mnemonic match — used by import conflict checks. */
export function findMnemonicInSnapshots(
  snapshots: GrayWalletSnapshot[],
  mnemonic: string,
): WalletDuplicate | null {
  return findMnemonicsInSnapshots(snapshots, mnemonic)[0] ?? null;
}

/**
 * Exact address match on overlapping chains — **any** wallet kind.
 * Used by import / watch conflict checks (first hit).
 */
export function findAddressInSnapshots(
  snapshots: GrayWalletSnapshot[],
  address: string,
  targetChains: GrayChainId[],
): WalletDuplicate | null {
  const matches = searchAddressesInSnapshots(snapshots, address, {
    chains: targetChains,
    mode: "exact",
  });
  if (!matches.length) return null;
  const byWallet = new Map<string, WalletDuplicate>();
  for (const m of matches) {
    const prev = byWallet.get(m.id);
    if (!prev) {
      byWallet.set(m.id, {
        id: m.id,
        label: m.label,
        kind: m.kind,
        chains: [m.chainId],
      });
    } else if (!prev.chains.includes(m.chainId)) {
      prev.chains.push(m.chainId);
    }
  }
  return [...byWallet.values()][0] ?? null;
}

/**
 * Search stored addresses.
 * - `exact` — full address equality (normalized)
 * - `prefix` — query is a prefix of the stored address (search / autocomplete)
 */
export function searchAddressesInSnapshots(
  snapshots: GrayWalletSnapshot[],
  query: string,
  options: {
    chains?: readonly GrayChainId[];
    mode?: "exact" | "prefix";
  } = {},
): AddressMatch[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const mode = options.mode ?? "prefix";
  const chainFilter = options.chains?.length
    ? new Set(options.chains)
    : null;
  const out: AddressMatch[] = [];

  for (const s of snapshots) {
    for (const row of s.chains) {
      if (chainFilter && !chainFilter.has(row.chainId)) continue;
      const normRow =
        normalizeAddress({
          chainId: row.chainId,
          address: row.address,
        }) ?? row.address;
      const hay = normRow.trim().toLowerCase();
      let ok = false;
      if (mode === "exact") {
        const normWant = normalizeAddress({
          chainId: row.chainId,
          address: query,
        });
        ok = !!normWant && hay === normWant.trim().toLowerCase();
      } else {
        // Prefix search — also try raw query against raw stored address
        ok =
          hay.startsWith(q) ||
          row.address.trim().toLowerCase().startsWith(q);
      }
      if (!ok) continue;
      out.push({
        id: s.id,
        label: s.label,
        kind: s.kind,
        chainId: row.chainId,
        address: row.address,
      });
    }
  }
  return out;
}

/**
 * Wallets that already hold an address derived from this private key.
 * Pass `family` to scope; omit to try every family in the allowlist.
 */
export function findPrivateKeysInSnapshots(
  snapshots: GrayWalletSnapshot[],
  privateKey: string,
  family: ChainFamily | undefined,
  chainId: GrayChainId | undefined,
  allowlist?: readonly GrayChainId[],
): WalletDuplicate[] {
  const families: ChainFamily[] = family
    ? [family]
    : uniqueFamiliesFromAllowlist(allowlist);
  const byId = new Map<string, WalletDuplicate>();

  for (const fam of families) {
    let target: GrayChainId[];
    let deriveId: GrayChainId;
    try {
      target = chainsForFamilyImport(fam, chainId, allowlist);
      deriveId = deriveChainIdForFamily(fam, chainId, allowlist);
    } catch {
      continue;
    }
    let derivedAddress: string;
    try {
      derivedAddress = deriveFromPrivateKey({
        privateKey,
        chainId: deriveId,
      }).address;
    } catch {
      continue;
    }
    const matches = searchAddressesInSnapshots(snapshots, derivedAddress, {
      chains: target,
      mode: "exact",
    });
    for (const m of matches) {
      const prev = byId.get(m.id);
      if (!prev) {
        byId.set(m.id, {
          id: m.id,
          label: m.label,
          kind: m.kind,
          chains: [m.chainId],
        });
      } else if (!prev.chains.includes(m.chainId)) {
        prev.chains.push(m.chainId);
      }
    }
  }
  return [...byId.values()];
}

/** First PK match — used by import conflict checks. */
export function findPrivateKeyInSnapshots(
  snapshots: GrayWalletSnapshot[],
  privateKey: string,
  family: ChainFamily,
  chainId?: GrayChainId,
  allowlist?: readonly GrayChainId[],
): WalletDuplicate | null {
  return (
    findPrivateKeysInSnapshots(
      snapshots,
      privateKey,
      family,
      chainId,
      allowlist,
    )[0] ?? null
  );
}

function uniqueFamiliesFromAllowlist(
  allowlist?: readonly GrayChainId[],
): ChainFamily[] {
  if (!allowlist?.length) {
    return [
      "evm",
      "solana",
      "utxo",
      "tron",
      "monero",
      "near",
      "stellar",
      "cosmos",
      "sui",
      "aptos",
      "gram",
      "algorand",
    ];
  }
  const seen = new Set<ChainFamily>();
  const out: ChainFamily[] = [];
  for (const id of allowlist) {
    try {
      const fam = requireChain(id).family;
      if (seen.has(fam)) continue;
      seen.add(fam);
      out.push(fam);
    } catch {
      /* skip unknown */
    }
  }
  return out;
}

export function targetChainsForImport(
  family: ChainFamily,
  chainId?: GrayChainId,
  allowlist?: readonly GrayChainId[],
): GrayChainId[] {
  return chainsForFamilyImport(family, chainId, allowlist);
}
