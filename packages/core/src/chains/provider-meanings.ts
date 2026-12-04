/**
 * Human-readable meaning of each provider lane.
 * Use in docs / admin / Console — same strings everywhere.
 */
export const PROVIDER_MEANINGS = {
  okx_then_alchemy: {
    id: "okx_then_alchemy",
    label: "OKX → Alchemy",
    summary:
      "OKX Web3 is primary for portfolio and activity. Alchemy is used on miss or error.",
  },
  okx: {
    id: "okx",
    label: "OKX only",
    summary: "OKX Web3 only — no Alchemy network slug for this chain.",
  },
  alchemy: {
    id: "alchemy",
    label: "Alchemy only",
    summary: "Not on the OKX map. Alchemy handles portfolio / activity / tokens.",
  },
  utxo: {
    id: "utxo",
    label: "UTXO lane",
    summary:
      "NOWNodes Blockbook → public explorers. Native coin only. Never OKX or Alchemy Addon.",
  },
  near: {
    id: "near",
    label: "NEAR RPC lane",
    summary:
      "NOWNodes Near shared RPC → public Near RPCs (FastNear / dRPC / …). Native NEAR balance + prepare/broadcast. Activity via Nearblocks.",
  },
  stellar: {
    id: "stellar",
    label: "Stellar Alchemy → NOWNodes",
    summary:
      "Alchemy Stellar Data API + RPC primary → NOWNodes Horizon fallback. No public Horizon. GRAY_FORCE_FALLBACKS=0 skips Alchemy.",
  },
  hedera: {
    id: "hedera",
    label: "Hedera Mirror lane",
    summary:
      "NOWNodes Hedera Mirror → public Mirror Node. Native HBAR balance + activity. Prepare/broadcast via consensus nodes (@hashgraph/sdk). GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  gram: {
    id: "gram",
    label: "Gram/TON lane",
    summary:
      "NOWNodes TON HTTP API (Gram) → public toncenter. Native TON balance + activity. Client builds Wallet W5 (default) or V4R2 BOC; broadcast via sendBoc. GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  polkadot: {
    id: "polkadot",
    label: "Polkadot Substrate lane",
    summary:
      "NOWNodes DOT JSON-RPC → public Polkadot HTTP RPC. Native DOT balance + transfer. Activity via Subscan when keyed, else empty. GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  bittensor: {
    id: "bittensor",
    label: "Bittensor Substrate lane",
    summary:
      "NOWNodes TAO JSON-RPC → Finney public RPC. Native TAO balance + transfer. Activity via Subscan when keyed, else empty. GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  cosmos: {
    id: "cosmos",
    label: "Cosmos Hub lane",
    summary:
      "NOWNodes ATOM LCD/Tendermint → publicnode. Native ATOM balance + MsgSend. Activity via LCD tx search. GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  algorand: {
    id: "algorand",
    label: "Algorand lane",
    summary:
      "NOWNodes Algod/Indexer → Algonode public. Native ALGO balance + payment tx. Activity via Indexer. GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  kaspa: {
    id: "kaspa",
    label: "Kaspa lane",
    summary:
      "NOWNodes Kaspa REST → api.kaspa.org public. Native KAS balance + UTXO-like send. Activity via full-transactions. GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  filecoin: {
    id: "filecoin",
    label: "Filecoin lane",
    summary:
      "NOWNodes Lotus JSON-RPC → Glif public. Native FIL balance + message send. Activity via Filfox API (Lotus has weak address history). GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  vechain: {
    id: "vechain",
    label: "VeChain Thor lane",
    summary:
      "NOWNodes Thorest REST → mainnet.vechain.org public. Native VET (+ VTHO energy) + clause transfer. Activity via /logs/transfer. GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  stacks: {
    id: "stacks",
    label: "Stacks lane",
    summary:
      "NOWNodes stacks-node REST → Hiro public. Native STX balance + transfer. Activity via Hiro extended API (NOWNodes is node-only). GRAY_FORCE_FALLBACKS=0 skips NOWNodes.",
  },
  cardano: {
    id: "cardano",
    label: "Cardano lane",
    summary:
      "NOWNodes Blockfrost (ada-blockfrost.nownodes.io) → Koios public (api.koios.rest). Native ADA balance + transfer. No Blockfrost project_id needed for public (Koios). GRAY_FORCE_FALLBACKS=0 skips NOWNodes. LI.FI unsupported.",
  },
  xrpl: {
    id: "xrpl",
    label: "XRP Ledger lane",
    summary:
      "NOWNodes XRPL JSON-RPC (xrp.nownodes.io) → public (xrplcluster.com / xrpl.ws). Native XRP Payment only. Activity via account_tx. GRAY_FORCE_FALLBACKS=0 skips NOWNodes. LI.FI unsupported.",
  },
  monero: {
    id: "monero",
    label: "Monero lane",
    summary:
      "Cloud = authenticated monerod proxy (Gray self-hosted e.g. xmr.gray3.io → NOWNodes → optional community remote) + broadcast. GRAY_FORCE_FALLBACKS=0 skips Gray. Client MoneroWallet does keys/sign + local view-key sync via Gray `/v1/monero/daemon` — never Cake/NOWNodes/Gray daemon keys from the client product path. Address-only portfolio returns needs_wallet_sync. Spend/view keys never uploaded. LI.FI unsupported.",
  },
  nft_alchemy: {
    id: "nft_alchemy",
    label: "Alchemy NFT",
    summary: "Alchemy NFT API v3 only. One chain per call — never multi fan-out.",
  },
  defi_okx: {
    id: "defi_okx",
    label: "OKX DeFi",
    summary:
      "OKX DeFi positions and prepareAction. Client signs; Gray never holds keys.",
  },
  swap_lifi: {
    id: "swap_lifi",
    label: "LI.FI",
    summary: "Swap and bridge quotes via LI.FI only.",
  },
  unsupported: {
    id: "unsupported",
    label: "Unsupported",
    summary: "Gray does not expose this capability on this chain today.",
  },
} as const;
