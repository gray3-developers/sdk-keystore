/**
 * Resolve all address formats for a chain (for persist + address(chain, true)).
 */
import type { GrayChainId } from "@gray3/core";
import type { AddressTypeEntry } from "../storage.js";
import {
  gramWalletAddresses,
  type GramWalletAddresses,
} from "./gram-wallet.js";
import {
  deriveUtxoAllAddresses,
  type UtxoAddressPathOverrides,
} from "./utxo-addresses.js";

export function gramAllAddresses(
  publicKey: Uint8Array,
): AddressTypeEntry[] {
  const g = gramWalletAddresses(publicKey);
  return [
    { address: g.w5, type: "w5" },
    { address: g.v4r2, type: "v4r2" },
  ];
}

export function gramAllAddressesFromPersisted(g: {
  w5: string;
  v4r2: string;
}): AddressTypeEntry[] {
  return [
    { address: g.w5, type: "w5" },
    { address: g.v4r2, type: "v4r2" },
  ];
}

export function defaultAllAddresses(address: string): AddressTypeEntry[] {
  return [{ address, type: "default" }];
}

export function resolveAllAddresses(input: {
  chainId: GrayChainId;
  index: number;
  primaryAddress: string;
  seed?: Uint8Array;
  privateKey?: Uint8Array;
  /** Gram compressed/ed25519 public key when known. */
  publicKey?: Uint8Array;
  gram?: { w5: string; v4r2: string };
  /** Bitcoin type-path overrides from `paths.bitcoin_*`. */
  bitcoinPaths?: UtxoAddressPathOverrides;
}): AddressTypeEntry[] {
  if (input.chainId === "bitcoin" || input.chainId === "litecoin") {
    if (input.seed || input.privateKey) {
      return deriveUtxoAllAddresses({
        chainId: input.chainId,
        index: input.index,
        ...(input.seed ? { seed: input.seed } : {}),
        ...(input.privateKey ? { privateKey: input.privateKey } : {}),
        ...(input.chainId === "bitcoin" && input.bitcoinPaths
          ? { paths: input.bitcoinPaths }
          : {}),
      });
    }
    return defaultAllAddresses(input.primaryAddress);
  }
  if (input.chainId === "gram") {
    if (input.gram?.w5 && input.gram?.v4r2) {
      return gramAllAddressesFromPersisted(input.gram);
    }
    if (input.publicKey) {
      return gramAllAddresses(input.publicKey);
    }
    return defaultAllAddresses(input.primaryAddress);
  }
  return defaultAllAddresses(input.primaryAddress);
}

export type { GramWalletAddresses };
