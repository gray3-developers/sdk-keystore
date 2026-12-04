import { getChainExplorer, type ChainExplorer } from "./explorers.js";
import { getNativeAsset, type NativeAsset } from "./native-assets.js";
import {
  pathSlotsForFamily,
  type ChainEntry,
  type PathSlots,
} from "./types.js";

/**
 * Public capability levels for Cloud `/v1/chains?include=capabilities`.
 * Digits only in `code` — never expose upstream vendor names to developers.
 *
 * 0 = unavailable · 1 = partial · 2 = available
 *
 * Developers read `status`. Gray support / admin use `code` to diagnose coverage
 * without revealing vendor routing (that stays in PROVIDER_MEANINGS, admin-only).
 */
export type SupportLevel = 0 | 1 | 2;

export type SupportStatus = "unavailable" | "partial" | "available";

/** One capability row: human status + stable digit for Gray/support. */
export type SupportCapability = {
  status: SupportStatus;
  code: SupportLevel;
};

/** Optional send annotation (memo / destination tag / note / comment). UI title only. */
export type TransferMemoCapability = {
  status: "available";
  /** Chain-conventional UI label. */
  title: "Destination Tag" | "Memo" | "Note" | "Comment";
  /** Always false for Gray — never required on receive or send. */
  required: false;
  /** Hint for UI validation. */
  format: "uint32" | "string";
};

/** What Gray Cloud offers on this chain (portfolio, activity, …). */
export type ChainCapabilities = {
  /** Full fungible holdings — GET /v1/portfolio (+ multi). */
  portfolio: SupportCapability;
  /** Single-token balance — GET /v1/balance (native or contract / mint / coin type). */
  balance: SupportCapability;
  /** Transfer / tx history — GET /v1/activity (single chain + cursor). */
  activity: SupportCapability;
  nfts: SupportCapability;
  defi: SupportCapability;
  swap: SupportCapability;
  /**
   * Client-signed transfers overall (prepare → sign → broadcast).
   * Prefer {@link nativeTransfer} / {@link tokenTransfer} for detail.
   */
  transactions: SupportCapability;
  /** Native coin transfer (`kind: "transfer"`). */
  nativeTransfer: SupportCapability;
  /**
   * Fungible token transfer (`kind: "token_transfer"`):
   * ERC-20 / SPL / TRC-20 / Move coin types. UTXO = unavailable.
   */
  tokenTransfer: SupportCapability;
  /** Single-token USD quote — GET /v1/prices. */
  prices: SupportCapability;
  /** Multi-token / multi-chain USD quotes — POST /v1/prices/multi (max 50). */
  pricesMulti: SupportCapability;
  /**
   * Optional send-only memo / destination tag / note / comment.
   * Omitted when the chain does not use shared-deposit annotations.
   * Wire field on prepare is always `memo?: string`.
   */
  transferMemo?: TransferMemoCapability;
  /** Webhook events for watched addresses on this chain. Added by cloud-api. */
  webhook?: WebhookCapability;
};

/** Message `type` values a webhook can deliver. */
export type WebhookEventType =
  | "native_transfer"
  | "token_transfer"
  | "nft_transfer"
  | "approval"
  | "swap"
  | "defi"
  | "contract_interaction";

export const WEBHOOK_EVENT_TYPES: readonly WebhookEventType[] = [
  "native_transfer",
  "token_transfer",
  "nft_transfer",
  "approval",
  "swap",
  "defi",
  "contract_interaction",
] as const;

/**
 * Webhook support on one chain. `status` says whether Gray3 watches the chain;
 * `inPlan` and `enabled` say whether this project gets its events.
 */
export type WebhookCapability = SupportCapability & {
  /** Event types sent for watched addresses (empty when unavailable). */
  events: WebhookEventType[];
  /** Blocks a transaction waits before the `confirmed: true` message. */
  confirmations?: number;
  /** The project owner's plan includes webhooks. */
  inPlan: boolean;
  /** The chain is switched on in this project's webhook networks. */
  enabled: boolean;
};

/** Whether a project can use a chain (`GET /v1/chains/all`). */
export type ChainAccess = {
  /** The project owner's plan includes the chain. */
  inPlan: boolean;
  /** Not switched off on the account or the project. */
  enabled: boolean;
  /** `inPlan && enabled` — API calls on this chain are accepted. */
  usable: boolean;
};

/** Public catalog row returned by cloud-api (and @gray3/cloud). */
export type PublicChainSummary = {
  id: string;
  name: string;
  family: string;
  /**
   * Editable HD path slots after locked purpose + coin type (`1` | `2` | `3`).
   * See {@link PathSlots} / `pathSlotsForFamily`.
   */
  pathSlots: PathSlots;
  /** Static native coin — catalog metadata, never read on-chain. */
  native: NativeAsset;
  /** Static block explorer base URL — catalog only. */
  explorer: ChainExplorer;
  /**
   * `true` for testnet catalog rows (`ethereum-sepolia`, `polygon-amoy`, …).
   * Omitted / false for mainnets.
   */
  isTestnet?: boolean;
  /**
   * For testnet chains, the mainnet sibling Gray chain id
   * (e.g. `"ethereum"` for `"ethereum-sepolia"`).
   */
  mainnetId?: string;
  /** Present only when the client requests `include=capabilities`. */
  capabilities?: ChainCapabilities;
};

/** One row of `GET /v1/chains/all`: every Gray3 chain, with this project's access. */
export type PublicChainCatalogEntry = PublicChainSummary & {
  capabilities: ChainCapabilities;
  access: ChainAccess;
};

export type ToPublicChainSummaryOptions = {
  /** When true, attach the `capabilities` matrix. */
  includeCapabilities?: boolean;
};

/**
 * Meaning of each digit — safe for public docs.
 * Vendor routing stays admin-only (PROVIDER_MEANINGS).
 */
export const SUPPORT_CODE_MEANINGS = {
  0: {
    code: 0 as const,
    status: "unavailable" as const,
    label: "Unavailable",
    summary: "This capability is not offered on the chain.",
  },
  1: {
    code: 1 as const,
    status: "partial" as const,
    label: "Partial",
    summary:
      "Capability works with limits (for example native-asset only, or coverage that depends on network readiness).",
  },
  2: {
    code: 2 as const,
    status: "available" as const,
    label: "Available",
    summary: "Capability is fully available for this chain on Gray Cloud.",
  },
} as const;

const STATUS_BY_CODE: Record<SupportLevel, SupportStatus> = {
  0: "unavailable",
  1: "partial",
  2: "available",
};

function capability(code: SupportLevel): SupportCapability {
  return { status: STATUS_BY_CODE[code], code };
}

export function toPublicCapabilities(chain: ChainEntry): ChainCapabilities {
  const holdings = capability(mapHoldings(chain.portfolio));
  const priceCap = capability(mapPrices(chain.portfolio));
  const native = capability(mapNativeTransfer(chain));
  const tokens = capability(mapTokenTransfer(chain));
  const txCode = Math.max(native.code, tokens.code) as SupportLevel;
  const transferMemo = transferMemoForChain(chain.id);
  return {
    portfolio: holdings,
    balance: holdings,
    activity: capability(mapPortfolioOrActivity(chain.activity)),
    nfts: capability(mapNfts(chain.nfts)),
    defi: capability(chain.defi === "unsupported" ? 0 : 2),
    swap: capability(chain.swap === "unsupported" ? 0 : 2),
    transactions: capability(txCode),
    nativeTransfer: native,
    tokenTransfer: tokens,
    prices: priceCap,
    pricesMulti: priceCap,
    ...(transferMemo ? { transferMemo } : {}),
  };
}

export function toPublicChainSummary(
  chain: ChainEntry,
  options: ToPublicChainSummaryOptions = {},
): PublicChainSummary {
  // For testnet chains, get native asset from mainnet sibling
  const assetChainId = chain.mainnetId ?? chain.id;
  const native =
    getNativeAsset(assetChainId) ?? {
      symbol: "ETH",
      name: chain.name,
      decimals: 18,
    };
  // For testnet chains, get explorer from mainnet sibling (or undefined)
  const explorer = getChainExplorer(chain.id) ??
    (chain.mainnetId ? getChainExplorer(chain.mainnetId) : undefined) ?? {
      url: "https://etherscan.io",
    };

  const row: PublicChainSummary = {
    id: chain.id,
    name: chain.name,
    family: chain.family,
    pathSlots: pathSlotsForFamily(chain.family),
    native,
    explorer,
  };

  if (chain.isTestnet) {
    row.isTestnet = true;
    if (chain.mainnetId) {
      row.mainnetId = chain.mainnetId;
    }
  }

  if (options.includeCapabilities) {
    row.capabilities = toPublicCapabilities(chain);
  }

  return row;
}

/** Lanes whose portfolio lists the chain's fungible tokens, not just the coin. */
const TOKEN_PORTFOLIO_LANES: ReadonlySet<string> = new Set([
  "near",
  "hedera",
  "gram",
  "cosmos",
  "algorand",
  "stacks",
  "cardano",
  "xrpl",
]);

/** Portfolio / balance level. Activity keeps {@link mapPortfolioOrActivity}. */
function mapHoldings(lane: ChainEntry["portfolio"]): SupportLevel {
  return TOKEN_PORTFOLIO_LANES.has(lane) ? 2 : mapPortfolioOrActivity(lane);
}

function mapPortfolioOrActivity(lane: ChainEntry["portfolio"]): SupportLevel {
  switch (lane) {
    case "unsupported":
      return 0;
    case "utxo":
      return 1; // native coin only
    case "near":
      return 1; // native NEAR only
    case "stellar":
      return 2; // native + classic trustlines via Alchemy/Horizon
    case "hedera":
      return 1; // native HBAR only
    case "gram":
      return 1; // native TON only
    case "polkadot":
      return 1; // native DOT only
    case "bittensor":
      return 1; // native TAO only
    case "cosmos":
      return 1; // native ATOM only
    case "algorand":
      return 1; // native ALGO only
    case "kaspa":
      return 1; // native KAS only
    case "filecoin":
      return 1; // native FIL only
    case "vechain":
      return 1; // native VET + VTHO energy when > 0
    case "stacks":
      return 1; // native STX only
    case "cardano":
      return 1; // native ADA only
    case "xrpl":
      return 1; // native XRP only
    case "monero":
      return 1; // native XMR only — after client wallet sync
    default:
      return 2;
  }
}

function mapNfts(lane: ChainEntry["nfts"]): SupportLevel {
  switch (lane) {
    case "unsupported":
      return 0;
    case "alchemy_partial":
      return 1;
    default:
      return 2;
  }
}

function mapSend(level: ChainEntry["send"]): SupportLevel {
  switch (level) {
    case "unsupported":
      return 0;
    case "partial":
      return 1;
    default:
      return 2;
  }
}

/** Native coin prepare/broadcast readiness. */
function mapNativeTransfer(chain: ChainEntry): SupportLevel {
  return mapSend(chain.send);
}

/**
 * Fungible token_transfer readiness by family.
 * EVM / solana / sui / aptos / tron = full when send is full.
 * UTXO / movement = unavailable (no fungible prepare).
 */
function mapTokenTransfer(chain: ChainEntry): SupportLevel {
  if (chain.send === "unsupported") return 0;
  switch (chain.family) {
    case "evm":
    case "solana":
    case "sui":
    case "aptos":
    case "tron":
      return chain.send === "full" ? 2 : 1;
    case "utxo":
    case "movement":
    case "near":
    case "stellar":
    case "hedera":
    case "gram":
    case "polkadot":
    case "bittensor":
    case "cosmos":
      return 0;
    case "algorand":
      return 0;
    case "kaspa":
      return 0;
    case "filecoin":
      return 0;
    case "vechain":
      return 0;
    case "stacks":
      return 0;
    case "cardano":
      return 0;
    case "xrpl":
      return 0;
    case "monero":
      return 0;
    default:
      return 0;
  }
}

/** Prices require an OKX-mapped portfolio lane today. */
function mapPrices(portfolio: ChainEntry["portfolio"]): SupportLevel {
  if (portfolio === "okx" || portfolio === "okx_then_alchemy") return 2;
  return 0;
}

/** Optional send memo metadata — UI title only; wire field is always `memo`. */
function transferMemoForChain(
  chainId: string,
): TransferMemoCapability | undefined {
  switch (chainId) {
    case "xrpl":
      return {
        status: "available",
        title: "Destination Tag",
        required: false,
        format: "uint32",
      };
    case "stellar":
    case "cosmos":
    case "hedera":
    case "stacks":
      return {
        status: "available",
        title: "Memo",
        required: false,
        format: "string",
      };
    case "algorand":
      return {
        status: "available",
        title: "Note",
        required: false,
        format: "string",
      };
    case "gram":
      return {
        status: "available",
        title: "Comment",
        required: false,
        format: "string",
      };
    default:
      return undefined;
  }
}
