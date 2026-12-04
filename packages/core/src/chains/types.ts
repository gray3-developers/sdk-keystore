/**
 * Per-chain capability lanes — what Gray uses for each product surface.
 * Keep this small and honest; do not invent providers that are not wired.
 */

export type ChainFamily =
  | "evm"
  | "solana"
  | "sui"
  | "aptos"
  | "tron"
  | "utxo"
  | "movement"
  | "near"
  | "stellar"
  | "hedera"
  | "gram"
  | "polkadot"
  | "bittensor"
  | "cosmos"
  | "algorand"
  | "kaspa"
  | "filecoin"
  | "vechain"
  | "stacks"
  | "cardano"
  | "xrpl"
  | "monero";

/**
 * How many HD path segments are editable after locked purpose + coin type.
 * - `3` — classic BIP-44 shape (`account' / change / index`)
 * - `2` — Solana (`account' / change'`)
 * - `1` — short path or index-only (`Near` / `//{i}` / Monero account)
 */
export type PathSlots = 1 | 2 | 3;

/** Editable HD path slots for advanced path UI (by family). */
export function pathSlotsForFamily(family: ChainFamily): PathSlots {
  switch (family) {
    case "solana":
      return 2;
    case "near":
    case "stellar":
    case "gram":
    case "polkadot":
    case "bittensor":
    case "monero":
      return 1;
    default:
      // evm, utxo, tron, sui, aptos, movement, hedera, cosmos, …
      return 3;
  }
}

/** Portfolio / fungible balances */
export type PortfolioLane =
  | "okx_then_alchemy" // OKX primary → Alchemy on miss/error
  | "okx" // OKX only (no Alchemy slug)
  | "alchemy" // Alchemy only (not on OKX map)
  | "utxo" // NOWNodes / public explorers — native coin only
  | "near" // NOWNodes Near RPC → public RPCs; native balance + send; Nearblocks activity
  | "stellar" // Alchemy Stellar Data/RPC → NOWNodes Horizon (no public)
  | "hedera" // NOWNodes Mirror → public Mirror; native HBAR; consensus SDK send
  | "gram" // NOWNodes TON HTTP → public toncenter; native TON (Gram)
  | "polkadot" // NOWNodes DOT JSON-RPC → publicnode; native DOT; Substrate send
  | "bittensor" // NOWNodes TAO JSON-RPC → Finney public; native TAO; Substrate send
  | "cosmos" // NOWNodes ATOM LCD/Tendermint → publicnode; native ATOM; Cosmos SDK send
  | "algorand" // NOWNodes Algod/Indexer → Algonode public; native ALGO; payment tx
  | "kaspa" // NOWNodes Kaspa REST → api.kaspa.org; native KAS; UTXO-like send
  | "filecoin" // NOWNodes Lotus JSON-RPC → Glif public; native FIL; Filfox activity
  | "vechain" // NOWNodes Thorest REST → mainnet.vechain.org; VET + VTHO; clause txs
  | "stacks" // NOWNodes stacks-node REST → Hiro public; native STX; Hiro extended activity
  | "cardano" // NOWNodes Blockfrost → Koios public; native ADA; Shelley addr1…
  | "xrpl" // NOWNodes XRPL JSON-RPC → public cluster; native XRP; classic r… address
  | "monero" // Gray daemon (self-host → NOWNodes) + client view-key sync — address-only portfolio returns needs_wallet_sync
  | "unsupported";

/** Transaction / transfer history */
export type ActivityLane = PortfolioLane;

/**
 * NFTs — Alchemy only when supported.
 * Never multi fan-out (cost).
 */
export type NftLane =
  | "alchemy" // EVM Alchemy NFT API
  | "alchemy_partial" // Solana / Sui / Aptos — slug may exist; product depends on Alchemy plan
  | "unsupported";

/** DeFi positions / prepare — OKX DeFi only */
export type DefiLane = "okx" | "unsupported";

/** Swap / bridge quotes — LI.FI only */
export type SwapLane = "lifi" | "unsupported";

/** Prepare / broadcast / gas readiness for client signing */
export type SendLevel = "full" | "partial" | "unsupported";

export type ChainEntry = {
  id: string;
  name: string;
  family: ChainFamily;
  portfolio: PortfolioLane;
  activity: ActivityLane;
  nfts: NftLane;
  defi: DefiLane;
  swap: SwapLane;
  send: SendLevel;
  /**
   * When OKX is off or misses, Alchemy multi-portfolio fan-out
   * is limited to this popular set (CU / latency bound).
   */
  multiAlchemyPopular: boolean;
  /**
   * When true, this is a testnet chain (e.g. ethereum-sepolia).
   * Testnets never have NFTs, DeFi, swap, or prices.
   */
  isTestnet?: boolean;
  /**
   * For testnet chains, the mainnet sibling Gray chain id.
   * Client uses this for address derivation (same HD path as mainnet).
   */
  mainnetId?: string;
};
