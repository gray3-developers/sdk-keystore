import type { GrayChainId, ChainFamily } from "@gray3/core";

/** Intent kinds for transaction preparation. */
export type TxIntentKind =
  | "transfer"
  | "token_transfer"
  | "nft_transfer"
  | "contract_call"
  | "from_request";

/** Native transfer (ETH, MATIC, etc.). */
export type TransferIntent = {
  kind: "transfer";
  chainId: GrayChainId;
  from: string;
  to: string;
  /** Wei / smallest unit as decimal string. */
  value: string;
  /** Optional calldata (e.g. for smart contract wallets). */
  data?: string;
  /**
   * Optional send annotation (destination tag / memo / note / comment).
   * UI title from `capabilities.transferMemo`. Never required.
   */
  memo?: string;
};

/** Fungible token transfer (ERC-20 / SPL / TRC-20 / Move coin type / …). */
export type TokenTransferIntent = {
  kind: "token_transfer";
  chainId: GrayChainId;
  from: string;
  to: string;
  /**
   * Token id for the chain:
   * - EVM: ERC-20 contract
   * - Solana: SPL mint
   * - Tron: TRC-20 contract
   * - Sui: coin type (e.g. `0x2::sui::SUI` or custom)
   * - Aptos: coin type (`0x1::coin::…`)
   */
  token: string;
  /** Token amount in smallest unit. */
  amount: string;
};

/** ERC-721 NFT transfer. */
export type NftTransferIntent = {
  kind: "nft_transfer";
  chainId: GrayChainId;
  from: string;
  to: string;
  /** ERC-721 contract address. */
  contract: string;
  /** Token ID. */
  tokenId: string;
};

/** Arbitrary contract call. */
export type ContractCallIntent = {
  kind: "contract_call";
  chainId: GrayChainId;
  from: string;
  to: string;
  /** Encoded calldata. */
  data: string;
  /** Optional native value. */
  value?: string;
};

/** Pre-built step from DeFi prepare / swap quote. */
export type FromRequestIntent = {
  kind: "from_request";
  request: {
    chainId?: string;
    from?: string;
    to?: string;
    data?: string;
    value?: string;
    [key: string]: unknown;
  };
};

export type TxIntent =
  | TransferIntent
  | TokenTransferIntent
  | NftTransferIntent
  | ContractCallIntent
  | FromRequestIntent;

// PrepareOptions removed — use @gray3/cloud transactions.prepare() instead.
// Flow: cloud prepare → [optional] cloud simulate → client sign → cloud broadcast

/** EVM unsigned transaction fields. */
export type EvmUnsignedTx = {
  chainId: GrayChainId;
  evmChainId: number;
  from: string;
  to: string;
  data: string;
  value: string;
  nonce: number;
  gasLimit: string;
  type: 0 | 2;
  maxFeePerGas?: string;
  maxPriorityFeePerGas?: string;
  gasPrice?: string;
};

/** Prepared transaction ready for signing (any family). */
export type PreparedTx = {
  chainId: GrayChainId;
  from: string;
  to: string;
  value: string;
  kind: TxIntentKind;
  unsignedPayload: {
    /** Provider family — may be `"move"` for sui/aptos/movement. */
    family: ChainFamily | "move";
    /** Family-specific unsigned fields from cloud prepare. */
    unsigned: EvmUnsignedTx | Record<string, unknown>;
    id?: string;
    warnings?: string[];
  };
};

/** Result of signing a prepared transaction. */
export type SignedTx = {
  signedPayload: string;
  /**
   * Transaction hash computed while signing, for chains whose broadcast cannot return one
   * (Gram: normalized external-message hash, 64 hex). Pass it to `transactions.broadcast`.
   */
  txHash?: string;
};
