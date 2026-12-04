/** monerod RPC endpoints the wallet uses — anything else is refused by the proxy. */
export const MONERO_PROXY_ALLOWED_PATHS: ReadonlySet<string> = new Set([
  "/json_rpc",
  "/get_blocks.bin",
  "/getblocks.bin",
  "/get_blocks_by_height.bin",
  "/getblocks_by_height.bin",
  "/get_hashes.bin",
  "/gethashes.bin",
  "/get_o_indexes.bin",
  "/get_outs.bin",
  "/get_output_distribution.bin",
  "/get_transaction_pool_hashes.bin",
  "/get_transaction_pool_hashes",
  "/get_transaction_pool",
  "/get_height",
  "/getheight",
  "/get_info",
  "/getinfo",
  "/get_transactions",
  "/gettransactions",
  "/send_raw_transaction",
  "/sendrawtransaction",
  "/is_key_image_spent",
]);

/** `null` when the request path is acceptable, else a reason string. */
export function checkMoneroProxyPath(rawUrl: string): string | null {
  if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) return "bad path";
  if (rawUrl.includes("%") || rawUrl.includes("\\") || rawUrl.includes(".."))
    return "bad path";
  if (rawUrl.includes("?") || rawUrl.includes("#")) return "bad path";
  if (!MONERO_PROXY_ALLOWED_PATHS.has(rawUrl)) return "path not allowed";
  return null;
}
