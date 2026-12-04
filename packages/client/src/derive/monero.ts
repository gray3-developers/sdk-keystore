/**
 * Synchronous Monero key / primary-address derivation for Gray BIP-39 HD wallets.
 *
 * Native Monero (Polyseed 16 / Legacy 25) has no BIP32 path — see `MoneroWallet`.
 * BIP-39 multi-chain HD matches Cake Wallet:
 *   BIP-39 seed → BIP32 secp256k1 m/44'/128'/{account}'/0/0
 *   → spend = sc_reduce32(priv) → view = sc_reduce32(keccak256(spend))
 *
 * Polyseed / Legacy ignore `paths.monero`; only BIP-39 uses this path.
 */
import { ed25519 } from "@noble/curves/ed25519";
import { keccak_256 } from "@noble/hashes/sha3";
import { base58xmr } from "@scure/base";
import { HDKey } from "@scure/bip32";
import { GrayError } from "@gray3/core";

export const MONERO_HD_COIN_TYPE = 128;
export const MONERO_MAINNET_PRIMARY_NETBYTE = 0x12;
export const MONERO_MAINNET_SUBADDRESS_NETBYTE = 0x2a;

export type MoneroKeys = {
  privateSpendKey: Uint8Array;
  privateViewKey: Uint8Array;
  publicSpendKey: Uint8Array;
  publicViewKey: Uint8Array;
  primaryAddress: string;
};

function bytesToNumberLE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    n = (n << 8n) + BigInt(bytes[i]!);
  }
  return n;
}

function numberToBytesLE(n: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let x = n;
  for (let i = 0; i < len; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** Reduce 32-byte buffer to a valid ed25519 scalar (Monero sc_reduce32). */
export function scReduce32(buf: Uint8Array): Uint8Array {
  const n = bytesToNumberLE(buf) % ed25519.CURVE.n;
  return numberToBytesLE(n === 0n ? 1n : n, 32);
}

export function secretToPub(priv: Uint8Array): Uint8Array {
  return ed25519.Point.BASE.multiply(bytesToNumberLE(priv)).toRawBytes();
}

/** Cake Wallet BIP-39 Monero path for HD account `accountIndex`. */
export function moneroBip39Path(accountIndex: number = 0): string {
  const account = Math.max(0, Math.floor(Number(accountIndex)) || 0);
  return `m/44'/128'/${account}'/0/0`;
}

export function encodeMoneroPrimaryAddress(
  publicSpendKey: Uint8Array,
  publicViewKey: Uint8Array,
  netbyte: number = MONERO_MAINNET_PRIMARY_NETBYTE,
): string {
  if (publicSpendKey.length !== 32 || publicViewKey.length !== 32) {
    throw new Error("Monero public keys must be 32 bytes");
  }
  const data = new Uint8Array(1 + 32 + 32);
  data[0] = netbyte;
  data.set(publicSpendKey, 1);
  data.set(publicViewKey, 33);
  const checksum = keccak_256(data).slice(0, 4);
  const full = new Uint8Array(69);
  full.set(data, 0);
  full.set(checksum, 65);
  return base58xmr.encode(full);
}

/** wallet2 `config::HASH_KEY_SUBADDRESS` = "SubAddr" plus its NUL terminator (8 bytes). */
const SUBADDRESS_DOMAIN = new Uint8Array([
  0x53, 0x75, 0x62, 0x41, 0x64, 0x64, 0x72, 0x00,
]);

function u32le(n: number): Uint8Array {
  const out = new Uint8Array(4);
  out[0] = n & 0xff;
  out[1] = (n >>> 8) & 0xff;
  out[2] = (n >>> 16) & 0xff;
  out[3] = (n >>> 24) & 0xff;
  return out;
}

/**
 * Monero subaddress (mainnet `8…`). Index `(0,0)` is the primary `4…` address.
 * Formula matches wallet2: m = Hs("SubAddr\0" || view_secret || major_le || minor_le)
 * — the domain separator is the 8-byte NUL-terminated string `"SubAddr\0"`.
 */
export function deriveMoneroSubaddress(
  keys: Pick<
    MoneroKeys,
    "privateViewKey" | "publicSpendKey" | "publicViewKey"
  >,
  accountIndex: number = 0,
  addressIndex: number = 0,
): string {
  for (const [name, v] of [
    ["accountIndex", accountIndex],
    ["addressIndex", addressIndex],
  ] as const) {
    if (!Number.isInteger(v) || v < 0 || v > 0xffff_ffff) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Monero ${name} must be an integer in [0, 2^32)`,
      });
    }
  }
  if (accountIndex === 0 && addressIndex === 0) {
    return encodeMoneroPrimaryAddress(keys.publicSpendKey, keys.publicViewKey);
  }
  const prefix = SUBADDRESS_DOMAIN;
  const material = new Uint8Array(prefix.length + 32 + 8);
  material.set(prefix, 0);
  material.set(keys.privateViewKey, prefix.length);
  material.set(u32le(accountIndex >>> 0), prefix.length + 32);
  material.set(u32le(addressIndex >>> 0), prefix.length + 36);
  const m = scReduce32(keccak_256(material));
  const D = ed25519.Point.fromBytes(keys.publicSpendKey).add(
    ed25519.Point.BASE.multiply(bytesToNumberLE(m)),
  );
  const C = D.multiply(bytesToNumberLE(keys.privateViewKey));
  return encodeMoneroPrimaryAddress(
    D.toRawBytes(),
    C.toRawBytes(),
    MONERO_MAINNET_SUBADDRESS_NETBYTE,
  );
}

/** Rebuild full MoneroKeys from a 32-byte spend secret (import / export path). */
export function moneroKeysFromSpendSecret(spend: Uint8Array): MoneroKeys {
  const privateSpendKey = scReduce32(spend);
  const privateViewKey = scReduce32(keccak_256(privateSpendKey));
  const publicSpendKey = secretToPub(privateSpendKey);
  const publicViewKey = secretToPub(privateViewKey);
  return {
    privateSpendKey,
    privateViewKey,
    publicSpendKey,
    publicViewKey,
    primaryAddress: encodeMoneroPrimaryAddress(publicSpendKey, publicViewKey),
  };
}

export function decodeMoneroAddress(address: string): {
  netbyte: number;
  publicSpendKey: Uint8Array;
  publicViewKey: Uint8Array;
} | null {
  try {
    const decoded = base58xmr.decode(address.trim());
    if (decoded.length !== 69) return null;
    const payload = decoded.slice(0, 65);
    const checksum = decoded.slice(65);
    const expect = keccak_256(payload).slice(0, 4);
    for (let i = 0; i < 4; i++) {
      if (checksum[i] !== expect[i]) return null;
    }
    const netbyte = decoded[0]!;
    if (
      netbyte !== MONERO_MAINNET_PRIMARY_NETBYTE &&
      netbyte !== MONERO_MAINNET_SUBADDRESS_NETBYTE
    ) {
      return null;
    }
    return {
      netbyte,
      publicSpendKey: decoded.slice(1, 33),
      publicViewKey: decoded.slice(33, 65),
    };
  } catch {
    return null;
  }
}

export function isValidMoneroAddressFormat(address: string): boolean {
  return decodeMoneroAddress(address) !== null;
}

/**
 * Derive Monero spend/view keys + primary address from BIP-39 seed bytes.
 * Cake-compatible: BIP32 `m/44'/128'/{account}'/0/0` (or an explicit path string).
 */
export function deriveMoneroKeysFromSeed(
  seed: Uint8Array,
  accountIndexOrPath: number | string = 0,
): MoneroKeys {
  const path =
    typeof accountIndexOrPath === "string"
      ? accountIndexOrPath.trim() || moneroBip39Path(0)
      : moneroBip39Path(accountIndexOrPath);
  const child = HDKey.fromMasterSeed(seed).derive(path);
  if (!child.privateKey || child.privateKey.length !== 32) {
    throw new Error(`Monero BIP-39 derive failed for path ${path}`);
  }
  return moneroKeysFromSpendSecret(child.privateKey);
}

export function moneroKeysToHex(keys: MoneroKeys): {
  privateSpendKey: string;
  privateViewKey: string;
  publicSpendKey: string;
  publicViewKey: string;
  primaryAddress: string;
} {
  const hex = (b: Uint8Array) =>
    [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return {
    privateSpendKey: hex(keys.privateSpendKey),
    privateViewKey: hex(keys.privateViewKey),
    publicSpendKey: hex(keys.publicSpendKey),
    publicViewKey: hex(keys.publicViewKey),
    primaryAddress: keys.primaryAddress,
  };
}
