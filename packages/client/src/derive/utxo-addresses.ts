/**
 * Multi-format UTXO addresses (BIP44/49/84/86) for bitcoin / litecoin.
 */
import { HDKey } from "@scure/bip32";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  getAddress,
  p2sh,
  p2wpkh,
} from "@scure/btc-signer/payment.js";
import { NETWORK, type BTC_NETWORK } from "@scure/btc-signer/utils.js";
import { GrayError, type GrayChainId } from "@gray3/core";
import type { AddressTypeEntry } from "../storage.js";

const LTC_NETWORK: BTC_NETWORK = {
  ...NETWORK,
  bech32: "ltc",
  pubKeyHash: 0x30,
  scriptHash: 0x32,
  wif: 0xb0,
};

function networkFor(chainId: GrayChainId): BTC_NETWORK {
  return chainId === "litecoin" ? LTC_NETWORK : NETWORK;
}

function hdPriv(seed: Uint8Array, path: string): Uint8Array {
  const child = HDKey.fromMasterSeed(seed).derive(path);
  if (!child.privateKey) {
    throw new GrayError({
      code: "internal",
      message: "HD derive produced no private key",
      httpStatus: 500,
    });
  }
  return new Uint8Array(child.privateKey);
}

/** Optional wallet-level path overrides (Bitcoin `paths.bitcoin_*`). */
export type UtxoAddressPathOverrides = {
  native?: string;
  nested?: string;
  legacy?: string;
  taproot?: string;
};

/**
 * All receive formats for bitcoin (4) or litecoin (3).
 * Uses BIP44/49/84/86 paths when `seed` is set; same-key encodings when only a private key.
 *
 * For Bitcoin, pass `paths` from `bitcoinTypePaths(familyPaths)` so
 * `bitcoin` / `bitcoin_native` / `bitcoin_nested` / `bitcoin_legacy` /
 * `bitcoin_taproot` override those types. Unset types use BIP defaults
 * at `index` (wallet account index).
 */
export function deriveUtxoAllAddresses(input: {
  chainId: GrayChainId;
  index: number;
  seed?: Uint8Array;
  privateKey?: Uint8Array;
  paths?: UtxoAddressPathOverrides;
}): AddressTypeEntry[] {
  const { chainId, index } = input;
  if (chainId !== "bitcoin" && chainId !== "litecoin") {
    throw new GrayError({
      code: "invalid_argument",
      message: `deriveUtxoAllAddresses only supports bitcoin/litecoin (got ${chainId})`,
    });
  }
  const coin = chainId === "litecoin" ? 2 : 0;
  const net = networkFor(chainId);
  // Absolute wallet-level overrides (paths.bitcoin / bitcoin_*) always win.
  // Unset types fall back to BIP defaults at `index` (wallet account index).
  const overrides = chainId === "bitcoin" ? input.paths : undefined;

  if (input.seed) {
    const legacyPath =
      overrides?.legacy ?? `m/44'/${coin}'/0'/0/${index}`;
    const nestedPath =
      overrides?.nested ?? `m/49'/${coin}'/0'/0/${index}`;
    const nativePath =
      overrides?.native ?? `m/84'/${coin}'/0'/0/${index}`;
    const tapPath =
      overrides?.taproot ?? `m/86'/${coin}'/0'/0/${index}`;

    const legacyPriv = hdPriv(input.seed, legacyPath);
    const nestedPriv = hdPriv(input.seed, nestedPath);
    const nativePriv = hdPriv(input.seed, nativePath);
    const nestedPub = secp256k1.getPublicKey(nestedPriv, true);

    const entries: AddressTypeEntry[] = [];
    if (chainId === "bitcoin") {
      const tapPriv = hdPriv(input.seed, tapPath);
      entries.push({
        address: getAddress("tr", tapPriv, net),
        type: "taproot",
      });
    }
    entries.push(
      {
        address: getAddress("wpkh", nativePriv, net),
        type: "native_segwit",
      },
      {
        address: p2sh(p2wpkh(nestedPub, net), net).address!,
        type: "nested_segwit",
      },
      {
        address: getAddress("pkh", legacyPriv, net),
        type: "legacy",
      },
    );
    return entries;
  }

  if (input.privateKey) {
    const pub = secp256k1.getPublicKey(input.privateKey, true);
    const entries: AddressTypeEntry[] = [];
    if (chainId === "bitcoin") {
      entries.push({
        address: getAddress("tr", input.privateKey, net),
        type: "taproot",
      });
    }
    entries.push(
      {
        address: getAddress("wpkh", input.privateKey, net),
        type: "native_segwit",
      },
      {
        address: p2sh(p2wpkh(pub, net), net).address!,
        type: "nested_segwit",
      },
      {
        address: getAddress("pkh", input.privateKey, net),
        type: "legacy",
      },
    );
    return entries;
  }

  throw new GrayError({
    code: "invalid_argument",
    message: "deriveUtxoAllAddresses requires seed or privateKey",
  });
}
