/**
 * Gray Credits meters (not provider compute units).
 * Exact credit costs per meter are configured in account plans / admin later.
 */
export type CreditMeter =
  | "portfolio_get"
  | "portfolio_multi"
  | "activity_list"
  | "nft_list"
  | "defi_positions"
  | "defi_multi"
  | "defi_prepare"
  | "defi_protocols"
  | "defi_protocol"
  | "defi_products_search"
  | "defi_product_detail"
  | "defi_action_form"
  | "swap_quote"
  | "route_status"
  | "tx_prepare"
  | "tx_broadcast"
  | "tx_receipt"
  | "tx_simulate"
  | "gas_estimate"
  | "token_get"
  | "price_get"
  | "price_multi"
  | "webhook_address_register"
  | "webhook_delivery"
  | "other";

export const CREDIT_METERS: readonly CreditMeter[] = [
  "portfolio_get",
  "portfolio_multi",
  "activity_list",
  "nft_list",
  "defi_positions",
  "defi_multi",
  "defi_prepare",
  "defi_protocols",
  "defi_protocol",
  "defi_products_search",
  "defi_product_detail",
  "defi_action_form",
  "swap_quote",
  "route_status",
  "tx_prepare",
  "tx_broadcast",
  "tx_receipt",
  "tx_simulate",
  "gas_estimate",
  "token_get",
  "price_get",
  "price_multi",
  "webhook_address_register",
  "webhook_delivery",
  "other",
] as const;
