/**
 * ERC-20 / ERC-721 calldata encoding (no ethers required).
 * Selectors: a9059cbb transfer, 095ea7b3 approve, 23b872dd transferFrom.
 */

import type { GrayChainId } from "@gray3/core";
import type { ContractCallIntent } from "./types.js";

function padAddress(address: string): string {
  const clean = address.toLowerCase().replace(/^0x/, "");
  return clean.padStart(64, "0");
}

function padUint256(value: string | bigint): string {
  const big = typeof value === "bigint" ? value : BigInt(value);
  return big.toString(16).padStart(64, "0");
}

/**
 * Encode ERC-20 transfer(address,uint256) calldata.
 * Selector: 0xa9059cbb
 */
export function encodeErc20Transfer(to: string, amount: string): string {
  const selector = "a9059cbb";
  const toParam = padAddress(to);
  const amountParam = padUint256(amount);
  return `0x${selector}${toParam}${amountParam}`;
}

/**
 * Encode ERC-20 approve(address,uint256) calldata.
 * Selector: 0x095ea7b3
 */
export function encodeErc20Approve(spender: string, amount: string): string {
  const selector = "095ea7b3";
  const spenderParam = padAddress(spender);
  const amountParam = padUint256(amount);
  return `0x${selector}${spenderParam}${amountParam}`;
}

/**
 * Build a `contract_call` intent for ERC-20 approve.
 */
export function buildErc20ApproveIntent(input: {
  chainId: GrayChainId;
  from: string;
  /** ERC-20 token contract. */
  token: string;
  /** Spender (router / protocol / vault). */
  spender: string;
  /** Allowance in token base units. Use max uint256 for unlimited. */
  amount: string;
}): ContractCallIntent {
  return {
    kind: "contract_call",
    chainId: input.chainId,
    from: input.from,
    to: input.token,
    data: encodeErc20Approve(input.spender, input.amount),
    value: "0",
  };
}

/**
 * Encode ERC-721 transferFrom(address,address,uint256) calldata.
 * Selector: 0x23b872dd
 */
export function encodeErc721Transfer(
  from: string,
  to: string,
  tokenId: string,
): string {
  const selector = "23b872dd";
  const fromParam = padAddress(from);
  const toParam = padAddress(to);
  const tokenIdParam = padUint256(tokenId);
  return `0x${selector}${fromParam}${toParam}${tokenIdParam}`;
}
