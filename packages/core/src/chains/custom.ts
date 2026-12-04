import { GrayError } from "../errors/gray-error.js";
import { isGrayChainId, type GrayChainId } from "./resolve.js";
import { type ChainFamily, type PathSlots } from "./types.js";
import type { NativeAsset } from "./native-assets.js";
import type { ChainExplorer } from "./explorers.js";

/**
 * User-defined network not in Gray catalog.
 * Only the EVM family is supported; other families throw `unsupported_capability`.
 */
export type CustomChainDefinition = {
  /** Unique id — must NOT collide with GRAY_CHAIN_IDS. */
  id: string;
  /** Display name (e.g. "Sonic Fork"). */
  name: string;
  /** Family — `"evm"` only. */
  family: "evm";
  /** Native asset metadata. */
  native: NativeAsset;
  /** Block explorer (`https://` only). */
  explorer: ChainExplorer;
  /**
   * User-provided RPC URL (required). Must be `https://`; `http://` is accepted
   * only for `localhost` / `127.0.0.1` / `[::1]` (local development nodes).
   */
  rpcUrl: string;
  /** EVM numeric chain id for EIP-155 signing (required for EVM). */
  evmChainId: number;
  /** True for testnets. */
  isTestnet?: boolean;
  /** Optional mainnet sibling hint (Gray or custom chain id). */
  mainnetId?: string;
};

/**
 * Internal shape after validation — includes isCustom marker.
 */
export type RegisteredCustomChain = CustomChainDefinition & {
  /** Always true for custom chains. */
  isCustom: true;
};

/**
 * Public summary shape for custom chains — matches ChainSummary from cloud.
 */
export type CustomChainSummary = {
  id: string;
  name: string;
  family: ChainFamily;
  /** Always `3` for custom EVM (BIP-44). */
  pathSlots: PathSlots;
  native: NativeAsset;
  explorer: ChainExplorer;
  rpcUrl: string;
  evmChainId: number;
  isTestnet?: boolean;
  mainnetId?: string;
  isCustom: true;
};

/**
 * Type guard — is this a valid CustomChainDefinition shape?
 */
export function isCustomChainDefinition(
  value: unknown,
): value is CustomChainDefinition {
  if (!value || typeof value !== "object") return false;
  const obj = value as Record<string, unknown>;
  return (
    typeof obj.id === "string" &&
    typeof obj.name === "string" &&
    obj.family === "evm" &&
    typeof obj.rpcUrl === "string" &&
    typeof obj.evmChainId === "number" &&
    obj.native != null &&
    typeof obj.native === "object" &&
    obj.explorer != null &&
    typeof obj.explorer === "object"
  );
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Origin-only form of a URL for error messages — RPC URLs often carry API keys
 * in the path or query string, so those parts are never echoed.
 */
export function redactUrl(url: string): string {
  try {
    const u = new URL(url);
    const hasMore =
      (u.pathname && u.pathname !== "/") || u.search || u.hash || u.username;
    return `${u.protocol}//${u.host}${hasMore ? "/…" : ""}`;
  } catch {
    return "<invalid url>";
  }
}

function assertSecureUrl(
  url: string,
  field: "rpcUrl" | "explorer.url",
  allowLoopbackHttp: boolean,
): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new GrayError({
      code: "invalid_argument",
      message: `Custom chain ${field} is not a valid URL`,
    });
  }
  if (parsed.protocol === "https:") return;
  if (
    allowLoopbackHttp &&
    parsed.protocol === "http:" &&
    LOOPBACK_HOSTS.has(parsed.hostname)
  ) {
    return;
  }
  throw new GrayError({
    code: "invalid_argument",
    message: allowLoopbackHttp
      ? `Custom chain ${field} must use https:// (http:// only for localhost / 127.0.0.1), got ${redactUrl(url)}`
      : `Custom chain ${field} must use https://, got ${redactUrl(url)}`,
  });
}

/**
 * Validate and normalize a custom chain definition.
 * Throws GrayError if invalid.
 */
export function assertCustomChain(def: unknown): RegisteredCustomChain {
  if (!def || typeof def !== "object") {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain definition must be an object",
    });
  }

  const obj = def as Record<string, unknown>;

  // id
  if (typeof obj.id !== "string" || !obj.id.trim()) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain id must be a non-empty string",
    });
  }
  const id = obj.id.trim().toLowerCase();

  // Must not collide with Gray catalog
  if (isGrayChainId(id)) {
    throw new GrayError({
      code: "invalid_argument",
      message: `Custom chain id "${id}" collides with Gray catalog`,
    });
  }

  // name
  if (typeof obj.name !== "string" || !obj.name.trim()) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain name must be a non-empty string",
    });
  }

  if (obj.family !== "evm") {
    throw new GrayError({
      code: "unsupported_capability",
      message: `Custom chains only support family "evm", got "${obj.family}"`,
    });
  }

  // rpcUrl
  if (typeof obj.rpcUrl !== "string" || !obj.rpcUrl.trim()) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain rpcUrl must be a non-empty string",
    });
  }
  const rpcUrl = obj.rpcUrl.trim();
  assertSecureUrl(rpcUrl, "rpcUrl", true);

  // evmChainId
  if (
    typeof obj.evmChainId !== "number" ||
    !Number.isInteger(obj.evmChainId) ||
    obj.evmChainId <= 0
  ) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain evmChainId must be a positive integer",
    });
  }

  // native
  if (!obj.native || typeof obj.native !== "object") {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain native must be an object",
    });
  }
  const native = obj.native as Record<string, unknown>;
  if (typeof native.symbol !== "string" || !native.symbol.trim()) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain native.symbol must be a non-empty string",
    });
  }
  if (typeof native.name !== "string" || !native.name.trim()) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain native.name must be a non-empty string",
    });
  }
  if (
    typeof native.decimals !== "number" ||
    !Number.isInteger(native.decimals) ||
    native.decimals < 0
  ) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain native.decimals must be a non-negative integer",
    });
  }

  // explorer
  if (!obj.explorer || typeof obj.explorer !== "object") {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain explorer must be an object",
    });
  }
  const explorer = obj.explorer as Record<string, unknown>;
  if (typeof explorer.url !== "string" || !explorer.url.trim()) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Custom chain explorer.url must be a non-empty string",
    });
  }
  assertSecureUrl(explorer.url.trim(), "explorer.url", false);

  // isTestnet (optional)
  const isTestnet =
    obj.isTestnet === true
      ? true
      : obj.isTestnet === false
        ? false
        : undefined;

  // mainnetId (optional)
  const mainnetId =
    typeof obj.mainnetId === "string" && obj.mainnetId.trim()
      ? obj.mainnetId.trim()
      : undefined;

  return {
    id,
    name: obj.name.trim(),
    family: "evm",
    native: {
      symbol: native.symbol.trim(),
      name: native.name.trim(),
      decimals: native.decimals,
    },
    explorer: { url: explorer.url.trim() },
    rpcUrl,
    evmChainId: obj.evmChainId,
    ...(isTestnet !== undefined ? { isTestnet } : {}),
    ...(mainnetId !== undefined ? { mainnetId } : {}),
    isCustom: true,
  };
}

/**
 * In-memory registry for custom chains.
 * Used by both Client SDK and Cloud SDK.
 */
export class CustomChainRegistry {
  private readonly chains = new Map<string, RegisteredCustomChain>();

  constructor(initialChains?: CustomChainDefinition[]) {
    if (initialChains) {
      for (const def of initialChains) {
        this.add(def);
      }
    }
  }

  /**
   * Register a custom chain.
   * Throws if id collides with Gray catalog or already registered.
   */
  add(def: CustomChainDefinition): RegisteredCustomChain {
    const validated = assertCustomChain(def);
    if (this.chains.has(validated.id)) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Custom chain "${validated.id}" is already registered`,
      });
    }
    this.chains.set(validated.id, validated);
    return validated;
  }

  /**
   * Remove a custom chain by id.
   * Returns true if removed, false if not found.
   */
  remove(id: string): boolean {
    return this.chains.delete(id.toLowerCase());
  }

  /**
   * Get a custom chain by id.
   */
  get(id: string): RegisteredCustomChain | undefined {
    return this.chains.get(id.toLowerCase());
  }

  /**
   * Check if a chain id is a registered custom chain.
   */
  has(id: string): boolean {
    return this.chains.has(id.toLowerCase());
  }

  /**
   * List all registered custom chains.
   */
  list(): RegisteredCustomChain[] {
    return [...this.chains.values()];
  }

  /**
   * Get all custom chain ids.
   */
  ids(): string[] {
    return [...this.chains.keys()];
  }

  /**
   * Get EVM chain id for a custom chain.
   */
  getEvmChainId(id: string): number | undefined {
    return this.chains.get(id.toLowerCase())?.evmChainId;
  }

  /**
   * Get RPC URL for a custom chain.
   */
  getRpcUrl(id: string): string | undefined {
    return this.chains.get(id.toLowerCase())?.rpcUrl;
  }

  /**
   * Check if a chain id is either a Gray chain or a custom chain.
   */
  isKnownChainId(id: string): boolean {
    return isGrayChainId(id) || this.has(id);
  }
}

/**
 * Check if a chain id is a custom chain id (not in Gray catalog).
 * Note: This only checks that it's NOT a Gray chain — doesn't verify registration.
 */
export function isCustomChainId(id: string): boolean {
  return !isGrayChainId(id);
}
