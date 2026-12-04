import {
  GRAY_CHAIN_IDS,
  GrayError,
  isGrayChainId,
  getChain,
  getNativeAsset,
  getChainExplorer,
  pathSlotsForFamily,
  CustomChainRegistry,
  assertCustomChain,
  isTestnetChain,
  type GrayChainId,
  type ChainEntry,
  type CustomChainDefinition,
  type RegisteredCustomChain,
  type NativeAsset,
  type ChainExplorer,
  type PathSlots,
} from "@gray3/core";
import {
  listDerivationPaths,
  type DerivationPathEntry,
} from "./paths.js";
import { getEvmChainId } from "./prepare/chain-ids.js";
import { ensurePolkadotCrypto } from "./derive/derive.js";

/**
 * Public chain summary — unified shape for Gray catalog and custom chains.
 */
export type ChainSummary = {
  id: string;
  name: string;
  family: string;
  /** Editable HD path slots after locked purpose + coin (`1` | `2` | `3`). */
  pathSlots: PathSlots;
  native: NativeAsset;
  explorer: ChainExplorer;
  isTestnet?: boolean;
  mainnetId?: string;
  /** True only for user-registered custom chains. */
  isCustom?: true;
  /** Present only for custom chains. */
  rpcUrl?: string;
  /** EVM chain id — present for EVM chains. */
  evmChainId?: number;
};

export type ChainsManagerOptions = {
  /** Gray chain allowlist (init-time). Omit for all. */
  chains?: readonly GrayChainId[];
  /** Custom chains to register at init. */
  customChains?: CustomChainDefinition[];
};

/**
 * Manages the client's enabled chains — Gray catalog + custom chains.
 *
 * - `ids` — effective allowlist (Gray enabled + custom enabled)
 * - `list()` — all chains (filtered catalog + custom)
 * - `add(ids)` — enable Gray catalog chain id(s) on the allowlist
 * - `remove(ids)` — disable Gray catalog chain id(s) on the allowlist
 * - `addCustom(def)` — register a custom chain
 * - `removeCustom(id)` — remove a custom chain
 * - `get(id)` — get chain info
 */
export class ChainsManager {
  private readonly grayAllowlist: Set<GrayChainId>;
  private readonly customRegistry: CustomChainRegistry;
  /** Custom chain ids that are enabled (in allowlist). */
  private readonly enabledCustom = new Set<string>();
  /**
   * When true, init chains was omitted — auto-enable new custom chains.
   * When false, init chains was set — new custom chains join allowlist.
   */
  private readonly autoEnableCustom: boolean;

  constructor(options: ChainsManagerOptions = {}) {
    // Gray allowlist
    if (options.chains?.length) {
      this.grayAllowlist = new Set<GrayChainId>();
      for (const id of options.chains) {
        if (!isGrayChainId(id)) {
          throw new GrayError({
            code: "invalid_argument",
            message: `Unknown chain id: ${String(id)}`,
          });
        }
        this.grayAllowlist.add(id);
      }
      if (!this.grayAllowlist.size) {
        throw new GrayError({
          code: "invalid_argument",
          message: "chains must include at least one Gray chain id",
        });
      }
      this.autoEnableCustom = true; // custom chains auto-join when chains was set
    } else {
      // No allowlist — every Gray mainnet; testnets are opt-in via `chains`.
      this.grayAllowlist = new Set(
        GRAY_CHAIN_IDS.filter((id) => !isTestnetChain(id)),
      );
      this.autoEnableCustom = true;
    }

    // Custom chains
    this.customRegistry = new CustomChainRegistry();
    if (options.customChains?.length) {
      for (const def of options.customChains) {
        const chain = this.customRegistry.add(def);
        // Auto-enable custom chains passed at init
        this.enabledCustom.add(chain.id);
      }
    }
  }

  /**
   * Effective chain id allowlist — Gray enabled + custom enabled.
   * This is the list wallets should use for derivation.
   */
  get ids(): readonly string[] {
    return [...this.grayAllowlist, ...this.enabledCustom];
  }

  /**
   * Gray-only chain ids, typed as `GrayChainId`.
   */
  get grayIds(): readonly GrayChainId[] {
    return [...this.grayAllowlist];
  }

  /**
   * Default HD paths for enabled Gray chains — includes Bitcoin slot keys
   * (`bitcoin`, `bitcoin_native`, `bitcoin_nested`, `bitcoin_legacy`,
   * `bitcoin_taproot`). Use as the create/import path form source.
   *
   * @example
   * client.chains.derivationPaths()
   * // → [{ key: "evm", path: "m/44'/60'/0'/0/0", family: "evm" },
   * //     { key: "bitcoin", path: "m/84'/0'/0'/0/0", addressType: "native_segwit" }, …]
   */
  derivationPaths(index = 0): DerivationPathEntry[] {
    return listDerivationPaths({ index, chains: this.grayIds });
  }

  /**
   * List all chains — Gray catalog (filtered) + custom chains.
   */
  list(): ChainSummary[] {
    const result: ChainSummary[] = [];

    // Gray catalog
    for (const id of this.grayAllowlist) {
      const entry = getChain(id);
      if (!entry) continue;
      const native = getNativeAsset(id);
      const explorer = getChainExplorer(id);
      result.push({
        id: entry.id,
        name: entry.name,
        family: entry.family,
        pathSlots: pathSlotsForFamily(entry.family),
        native: native ?? { symbol: "?", name: "Unknown", decimals: 18 },
        explorer: explorer ?? { url: "" },
        ...(entry.isTestnet ? { isTestnet: true } : {}),
        ...(entry.mainnetId ? { mainnetId: entry.mainnetId } : {}),
      });
    }

    // Custom chains
    for (const chain of this.customRegistry.list()) {
      result.push({
        id: chain.id,
        name: chain.name,
        family: chain.family,
        pathSlots: pathSlotsForFamily(chain.family),
        native: chain.native,
        explorer: chain.explorer,
        rpcUrl: chain.rpcUrl,
        evmChainId: chain.evmChainId,
        ...(chain.isTestnet ? { isTestnet: true } : {}),
        ...(chain.mainnetId ? { mainnetId: chain.mainnetId } : {}),
        isCustom: true,
      });
    }

    return result;
  }

  /**
   * Get chain info by id.
   */
  get(id: string): ChainSummary | undefined {
    // Check custom first
    const custom = this.customRegistry.get(id);
    if (custom) {
      return {
        id: custom.id,
        name: custom.name,
        family: custom.family,
        pathSlots: pathSlotsForFamily(custom.family),
        native: custom.native,
        explorer: custom.explorer,
        rpcUrl: custom.rpcUrl,
        evmChainId: custom.evmChainId,
        ...(custom.isTestnet ? { isTestnet: true } : {}),
        ...(custom.mainnetId ? { mainnetId: custom.mainnetId } : {}),
        isCustom: true,
      };
    }

    // Check Gray catalog
    if (isGrayChainId(id)) {
      const entry = getChain(id);
      if (!entry) return undefined;
      const native = getNativeAsset(id);
      const explorer = getChainExplorer(id);
      return {
        id: entry.id,
        name: entry.name,
        family: entry.family,
        pathSlots: pathSlotsForFamily(entry.family),
        native: native ?? { symbol: "?", name: "Unknown", decimals: 18 },
        explorer: explorer ?? { url: "" },
        ...(entry.isTestnet ? { isTestnet: true } : {}),
        ...(entry.mainnetId ? { mainnetId: entry.mainnetId } : {}),
      };
    }

    return undefined;
  }

  /**
   * Enable Gray catalog chain id(s) on this client's allowlist
   * (same ids as init `chains: [...]` — not custom networks).
   *
   * @example
   * client.chains.add("polygon");
   * client.chains.add(["arbitrum", "optimism"]);
   * // Polkadot / Bittensor enabled after create: init sr25519 before deriving
   * client.chains.add("polkadot");
   * await ensurePolkadotCrypto();
   */
  add(chainIds: GrayChainId | readonly GrayChainId[]): void {
    const list = Array.isArray(chainIds)
      ? [...chainIds]
      : [chainIds as GrayChainId];
    for (const id of list) {
      if (!isGrayChainId(id)) {
        throw new GrayError({
          code: "invalid_argument",
          message: `Unknown chain id: ${String(id)} — use addCustom() for custom networks`,
        });
      }
      this.grayAllowlist.add(id);
    }
    if (list.some((id) => ["polkadot", "bittensor"].includes(getChain(id)?.family ?? ""))) {
      // Warm-up only; derive paths still require `await ensurePolkadotCrypto()`.
      void ensurePolkadotCrypto().catch(() => undefined);
    }
  }

  /**
   * Disable Gray catalog chain id(s) on this client's allowlist.
   *
   * @example
   * client.chains.remove("near");
   * client.chains.remove(["bnb", "tron"]);
   */
  remove(chainIds: GrayChainId | readonly GrayChainId[]): void {
    const list = Array.isArray(chainIds)
      ? [...chainIds]
      : [chainIds as GrayChainId];
    for (const id of list) {
      if (!isGrayChainId(id)) {
        throw new GrayError({
          code: "invalid_argument",
          message: `Unknown chain id: ${String(id)} — use removeCustom() for custom networks`,
        });
      }
      this.grayAllowlist.delete(id);
    }
  }

  /**
   * Register a custom chain (user RPC / explorer).
   * Auto-enables it in the allowlist.
   */
  addCustom(def: CustomChainDefinition): ChainSummary {
    const chain = this.customRegistry.add(def);
    // Auto-enable
    this.enabledCustom.add(chain.id);
    return {
      id: chain.id,
      name: chain.name,
      family: chain.family,
      pathSlots: pathSlotsForFamily(chain.family),
      native: chain.native,
      explorer: chain.explorer,
      rpcUrl: chain.rpcUrl,
      evmChainId: chain.evmChainId,
      ...(chain.isTestnet ? { isTestnet: true } : {}),
      ...(chain.mainnetId ? { mainnetId: chain.mainnetId } : {}),
      isCustom: true,
    };
  }

  /**
   * Remove a custom chain by id.
   * Returns true if removed, false if not found or not a custom chain.
   */
  removeCustom(id: string): boolean {
    const removed = this.customRegistry.remove(id);
    if (removed) {
      this.enabledCustom.delete(id.toLowerCase());
    }
    return removed;
  }

  /**
   * Check if a chain id is known (Gray or custom).
   */
  has(id: string): boolean {
    return isGrayChainId(id) || this.customRegistry.has(id);
  }

  /**
   * Check if a chain id is enabled (in allowlist).
   */
  isEnabled(id: string): boolean {
    // Check Gray catalog first
    if (isGrayChainId(id)) {
      return this.grayAllowlist.has(id);
    }
    // Must be a custom chain — need explicit string cast for TS
    const customId: string = id;
    return this.enabledCustom.has(customId.toLowerCase());
  }

  /**
   * Check if a chain id is a custom chain.
   */
  isCustom(id: string): boolean {
    return this.customRegistry.has(id);
  }

  /**
   * Get the custom chain registry (internal use).
   * @internal
   */
  getCustomRegistry(): CustomChainRegistry {
    return this.customRegistry;
  }

  /**
   * Get EVM chain id for a Gray or custom chain.
   */
  getEvmChainId(id: string): number | undefined {
    const custom = this.customRegistry.getEvmChainId(id);
    if (custom !== undefined) return custom;
    return getEvmChainId(id as GrayChainId);
  }

  /**
   * Get RPC URL for a custom chain.
   */
  getRpcUrl(id: string): string | undefined {
    return this.customRegistry.getRpcUrl(id);
  }

  /**
   * Assert that a chain id is known and enabled.
   */
  assert(id: string): void {
    if (!this.has(id)) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Unknown chain id: ${id}`,
      });
    }
    if (!this.isEnabled(id)) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Chain ${id} is not enabled on this client`,
      });
    }
  }
}
