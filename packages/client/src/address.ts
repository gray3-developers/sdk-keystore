import { base58, base58xrp, bech32 } from "@scure/base";
import { sha256 } from "@noble/hashes/sha256";
import { decodeAddress, encodeAddress } from "@polkadot/util-crypto";
import { blake2b } from "@noble/hashes/blake2b";
import {
  GrayError,
  requireChain,
  type GrayChainId,
} from "@gray3/core";
import { checksumEvm, decodeCashAddr } from "./derive/derive.js";

function isCashAddrLike(address: string): boolean {
  const lower = address.trim().toLowerCase();
  return lower.includes(":") || /^[qp][02-9ac-hj-np-z]{41}$/.test(lower);
}
import { POLKADOT_SS58_PREFIX, BITTENSOR_SS58_PREFIX, COSMOS_BECH32_PREFIX, ALGORAND_HD_COIN_TYPE } from "./derive/derive.js";
import { isValidMoneroAddressFormat } from "./derive/monero.js";
import { fromBech32, toBech32 } from "@cosmjs/encoding";
import { c32addressDecode } from "c32check";
import { decodeCardanoMainnetAddress } from "./derive/cardano.js";
import { parseTonAddress } from "./derive/ton-address.js";

/** XRPL classic address: base58check (Ripple alphabet), version 0x00, 20-byte account id. */
function isValidXrplClassicAddress(address: string): boolean {
  let raw: Uint8Array;
  try {
    raw = base58xrp.decode(address);
  } catch {
    return false;
  }
  if (raw.length !== 25 || raw[0] !== 0x00) return false;
  const sum = sha256(sha256(raw.subarray(0, 21)));
  return sum.subarray(0, 4).every((b, i) => b === raw[21 + i]);
}

export type AddressValidation = {
  valid: boolean;
  message?: string;
  normalized?: string;
};

export function validateAddress(input: {
  chainId: GrayChainId;
  address: string;
}): AddressValidation {
  const address = input.address.trim();
  if (!address) {
    return { valid: false, message: "Empty address" };
  }

  const chain = requireChain(input.chainId);

  try {
    switch (chain.family) {
      case "evm": {
        if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
          return { valid: false, message: "Expected 0x + 40 hex chars" };
        }
        return { valid: true, normalized: checksumEvm(address) };
      }
      case "tron": {
        if (!/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(address)) {
          return { valid: false, message: "Expected Tron base58 T… address" };
        }
        base58.decode(address);
        return { valid: true, normalized: address };
      }
      case "solana": {
        const decoded = base58.decode(address);
        if (decoded.length !== 32) {
          return { valid: false, message: "Solana address must be 32 bytes" };
        }
        return { valid: true, normalized: address };
      }
      case "near": {
        // Implicit account: 64 hex chars. Named: account.near / sub.account.near
        const lower = address.toLowerCase();
        if (/^[0-9a-f]{64}$/.test(lower)) {
          return { valid: true, normalized: lower };
        }
        if (
          /^(([a-z\d]+[-_])*[a-z\d]+\.)*([a-z\d]+[-_])*[a-z\d]+$/.test(lower) &&
          lower.length >= 2 &&
          lower.length <= 64
        ) {
          return { valid: true, normalized: lower };
        }
        return {
          valid: false,
          message: "Expected NEAR implicit (64 hex) or named account",
        };
      }
      case "stellar": {
        if (!/^G[A-Z2-7]{55}$/.test(address)) {
          return {
            valid: false,
            message: "Expected Stellar G… account (56 chars)",
          };
        }
        return { valid: true, normalized: address };
      }
      case "hedera": {
        if (/^\d+\.\d+\.\d+$/.test(address)) {
          return { valid: true, normalized: address };
        }
        if (/^0x[0-9a-fA-F]{40}$/.test(address)) {
          return { valid: true, normalized: checksumEvm(address) };
        }
        return {
          valid: false,
          message: "Expected Hedera 0.0.N or 0x EVM alias",
        };
      }
      case "gram": {
        let parsed;
        try {
          parsed = parseTonAddress(address);
        } catch (e) {
          return {
            valid: false,
            message: e instanceof Error ? e.message : "Expected Gram/TON EQ…/UQ… or workchain:hex",
          };
        }
        if (parsed.testOnly) {
          return { valid: false, message: "TON testnet-only address on mainnet" };
        }
        if (parsed.workchain !== 0 && parsed.workchain !== -1) {
          return { valid: false, message: "TON workchain must be 0 or -1" };
        }
        return {
          valid: true,
          normalized: /^-?\d+:/.test(address) ? address.toLowerCase() : address,
        };
      }
      case "polkadot": {
        if (!/^[1-9A-HJ-NP-Za-km-z]{46,49}$/.test(address)) {
          return {
            valid: false,
            message: "Expected Polkadot SS58 address",
          };
        }
        try {
          const pub = decodeAddress(address);
          if (pub.length !== 32) {
            return {
              valid: false,
              message: "Polkadot address must be 32-byte public key",
            };
          }
          return {
            valid: true,
            normalized: encodeAddress(pub, POLKADOT_SS58_PREFIX),
          };
        } catch {
          return { valid: false, message: "Invalid Polkadot SS58 checksum" };
        }
      }
      case "bittensor": {
        if (!/^[1-9A-HJ-NP-Za-km-z]{46,49}$/.test(address)) {
          return {
            valid: false,
            message: "Expected Bittensor SS58 address",
          };
        }
        try {
          const pub = decodeAddress(address);
          if (pub.length !== 32) {
            return {
              valid: false,
              message: "Bittensor address must be 32-byte public key",
            };
          }
          return {
            valid: true,
            normalized: encodeAddress(pub, BITTENSOR_SS58_PREFIX),
          };
        } catch {
          return { valid: false, message: "Invalid Bittensor SS58 checksum" };
        }
      }
      case "cosmos": {
        if (!/^cosmos1[0-9a-z]{38}$/.test(address)) {
          return {
            valid: false,
            message: "Expected Cosmos Hub cosmos1… address",
          };
        }
        try {
          const { prefix, data } = fromBech32(address);
          if (prefix !== COSMOS_BECH32_PREFIX || data.length !== 20) {
            return {
              valid: false,
              message: "Invalid Cosmos Hub bech32 payload",
            };
          }
          return {
            valid: true,
            normalized: toBech32(COSMOS_BECH32_PREFIX, data),
          };
        } catch {
          return { valid: false, message: "Invalid Cosmos Hub bech32 checksum" };
        }
      }
      case "algorand": {
        // Algorand addresses are 58-character base32 strings (uppercase letters + 2-7)
        if (!/^[A-Z2-7]{58}$/.test(address)) {
          return {
            valid: false,
            message: "Expected Algorand address (58-char base32)",
          };
        }
        // Verify checksum by decoding and re-encoding
        try {
          const decoded = base32Decode(address);
          if (decoded.length !== 36) {
            return {
              valid: false,
              message: "Invalid Algorand address length",
            };
          }
          // Re-encode and compare for checksum validation
          const reEncoded = base32Encode(decoded);
          if (reEncoded !== address) {
            return {
              valid: false,
              message: "Invalid Algorand address checksum",
            };
          }
          return { valid: true, normalized: address };
        } catch {
          return { valid: false, message: "Invalid Algorand address encoding" };
        }
      }
      case "kaspa": {
        const normalized = address.trim().toLowerCase();
        if (!/^kaspa:[a-z0-9]+$/.test(normalized)) {
          return {
            valid: false,
            message: "Expected Kaspa address (kaspa:… bech32)",
          };
        }
        try {
          const decoded = decodeKaspaAddress(normalized);
          const reEncoded = encodeKaspaAddress(
            decoded.payload,
            decoded.version,
          );
          if (reEncoded !== normalized) {
            return {
              valid: false,
              message: "Invalid Kaspa address checksum",
            };
          }
          return { valid: true, normalized: reEncoded };
        } catch {
          return { valid: false, message: "Invalid Kaspa address encoding" };
        }
      }
      case "filecoin": {
        const normalized = address.trim();
        // f0 ID, f1 secp256k1, f2 actor, f3 BLS, f4 delegated (incl. f410 FEVM)
        if (!/^f[0-4][a-z0-9]+$/i.test(normalized)) {
          return {
            valid: false,
            message: "Expected Filecoin mainnet address (f0/f1/f2/f3/f4…)",
          };
        }
        try {
          const ok = validateFilecoinAddress(normalized);
          if (!ok) {
            return {
              valid: false,
              message: "Invalid Filecoin address checksum",
            };
          }
          return { valid: true, normalized: normalized.toLowerCase() };
        } catch {
          return { valid: false, message: "Invalid Filecoin address encoding" };
        }
      }
      case "vechain": {
        if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
          return { valid: false, message: "Expected 0x + 40 hex chars" };
        }
        return { valid: true, normalized: checksumEvm(address) };
      }
      case "stacks": {
        const normalized = address.trim();
        if (!/^S[PM][0-9A-Z]{38,40}$/i.test(normalized)) {
          return {
            valid: false,
            message: "Expected Stacks mainnet address (SP…/SM…)",
          };
        }
        try {
          const [version] = c32addressDecode(normalized);
          if (version !== 22 && version !== 20) {
            return {
              valid: false,
              message: "Stacks lane is mainnet-only (SP…/SM…)",
            };
          }
          return { valid: true, normalized };
        } catch {
          return { valid: false, message: "Invalid Stacks address checksum" };
        }
      }
      case "cardano": {
        const normalized = address.trim();
        if (!/^addr1[0-9a-z]+$/i.test(normalized)) {
          return {
            valid: false,
            message: "Expected Cardano mainnet Shelley address (addr1…)",
          };
        }
        if (normalized.length < 50 || normalized.length > 120) {
          return { valid: false, message: "Invalid Cardano address length" };
        }
        try {
          decodeCardanoMainnetAddress(normalized.toLowerCase());
          return { valid: true, normalized: normalized.toLowerCase() };
        } catch (e) {
          return {
            valid: false,
            message: e instanceof Error ? e.message : "Invalid Cardano address encoding",
          };
        }
      }
      case "xrpl": {
        const normalized = address.trim();
        if (!/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(normalized)) {
          return {
            valid: false,
            message: "Expected XRPL classic address (r…)",
          };
        }
        if (!isValidXrplClassicAddress(normalized)) {
          return {
            valid: false,
            message: "Invalid XRPL classic address checksum",
          };
        }
        return { valid: true, normalized };
      }
      case "monero": {
        const normalized = address.trim();
        if (!/^[48][0-9A-Za-z]{94,105}$/.test(normalized)) {
          return {
            valid: false,
            message:
              "Expected Monero mainnet primary (4…) or subaddress (8…)",
          };
        }
        if (!isValidMoneroAddressFormat(normalized)) {
          return {
            valid: false,
            message: "Invalid Monero address checksum",
          };
        }
        return { valid: true, normalized };
      }
      case "sui":
      case "aptos":
      case "movement": {
        if (!/^0x[0-9a-fA-F]{1,64}$/.test(address)) {
          return { valid: false, message: "Expected 0x hex address" };
        }
        return { valid: true, normalized: address.toLowerCase() };
      }
      case "utxo": {
        if (chain.id === "ecash" || (chain.id === "bitcoincash" && isCashAddrLike(address))) {
          const prefix = chain.id === "ecash" ? "ecash" : "bitcoincash";
          const decoded = decodeCashAddr(address, prefix);
          const body = address.trim().toLowerCase().split(":").pop()!;
          return { valid: true, normalized: `${decoded.prefix}:${body}` };
        }
        if (address.includes(":")) {
          return { valid: false, message: "Unexpected address prefix" };
        }
        if (address.toLowerCase().startsWith("bc1") || address.toLowerCase().startsWith("ltc1")) {
          bech32.decode(address as `${string}1${string}`);
          return { valid: true, normalized: address };
        }
        base58.decode(address);
        return { valid: true, normalized: address };
      }
      default: {
        const _exhaustive: never = chain.family;
        return {
          valid: false,
          message: `No address rules for ${_exhaustive}`,
        };
      }
    }
  } catch (err) {
    return {
      valid: false,
      message: err instanceof Error ? err.message : "Invalid address",
    };
  }
}

export function isValidAddress(input: {
  chainId: GrayChainId;
  address: string;
}): boolean {
  return validateAddress(input).valid;
}

/**
 * Return the canonical address form for a chain, or `undefined` if invalid.
 * (EVM checksum, Move lowercase hex, etc.)
 */
export function normalizeAddress(input: {
  chainId: GrayChainId;
  address: string;
}): string | undefined {
  const result = validateAddress(input);
  if (!result.valid) return undefined;
  return result.normalized ?? input.address.trim();
}

export function assertValidAddress(input: {
  chainId: GrayChainId;
  address: string;
}): string {
  const normalized = normalizeAddress(input);
  if (!normalized) {
    const result = validateAddress(input);
    throw new GrayError({
      code: "invalid_argument",
      message: result.message ?? "Invalid address",
    });
  }
  return normalized;
}

/** RFC 4648 base32 encode (no padding, uppercase). */
function base32Encode(data: Uint8Array): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  let output = "";
  for (let i = 0; i < data.length; i++) {
    value = (value << 8) | data[i]!;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += alphabet[(value << (5 - bits)) & 31];
  }
  return output;
}

/** RFC 4648 base32 decode (no padding, uppercase). */
function base32Decode(str: string): Uint8Array {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const lookup = new Map<string, number>();
  for (let i = 0; i < alphabet.length; i++) {
    lookup.set(alphabet[i]!, i);
  }
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (let i = 0; i < str.length; i++) {
    const idx = lookup.get(str[i]!);
    if (idx === undefined) {
      throw new Error(`Invalid base32 character: ${str[i]}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

const KASPA_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const KASPA_REV = (() => {
  const t = new Array<number>(128).fill(100);
  for (let i = 0; i < KASPA_CHARSET.length; i++) {
    t[KASPA_CHARSET.charCodeAt(i)] = i;
  }
  return t;
})();

function kaspaPolymod(values: Iterable<number>): bigint {
  let c = 1n;
  for (const d of values) {
    const c0 = c >> 35n;
    c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(d);
    if (c0 & 0x01n) c ^= 0x98f2bc8e61n;
    if (c0 & 0x02n) c ^= 0x79b76d99e2n;
    if (c0 & 0x04n) c ^= 0xf33e5fb3c4n;
    if (c0 & 0x08n) c ^= 0xae2eabe2a8n;
    if (c0 & 0x10n) c ^= 0x1e4f43e470n;
  }
  return c ^ 1n;
}

function kaspaConv8to5(payload: number[]): number[] {
  const padding = payload.length % 5 === 0 ? 0 : 1;
  const five = new Array<number>(
    Math.floor((payload.length * 8) / 5) + padding,
  ).fill(0);
  let idx = 0;
  let buff = 0;
  let bits = 0;
  for (const byte of payload) {
    buff = (buff << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      five[idx++] = (buff >> bits) & 31;
      buff &= (1 << bits) - 1;
    }
  }
  if (bits > 0) five[idx] = (buff << (5 - bits)) & 31;
  return five;
}

function kaspaConv5to8(payload: number[]): number[] {
  const eight = new Array<number>(Math.floor((payload.length * 5) / 8)).fill(0);
  let idx = 0;
  let buff = 0;
  let bits = 0;
  for (const c of payload) {
    buff = (buff << 5) | c;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      eight[idx++] = (buff >> bits) & 0xff;
      buff &= (1 << bits) - 1;
    }
  }
  return eight;
}

function encodeKaspaAddress(
  payload: Uint8Array,
  version: 0 | 1 | 8 = 0,
): string {
  const prefix = "kaspa";
  const five = kaspaConv8to5([version, ...payload]);
  const fivePrefix = [...prefix].map((c) => c.charCodeAt(0) & 0x1f);
  const chk = kaspaPolymod([...fivePrefix, 0, ...five, 0, 0, 0, 0, 0, 0, 0, 0]);
  const be = new Uint8Array(8);
  let v = chk;
  for (let i = 7; i >= 0; i--) {
    be[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  const chk5 = kaspaConv8to5([...be.subarray(3)]);
  const body = [...five, ...chk5].map((n) => KASPA_CHARSET[n]!).join("");
  return `${prefix}:${body}`;
}

function decodeKaspaAddress(address: string): {
  version: 0 | 1 | 8;
  payload: Uint8Array;
} {
  const colon = address.indexOf(":");
  if (colon <= 0) throw new Error("missing prefix");
  const prefix = address.slice(0, colon);
  const body = address.slice(colon + 1);
  if (prefix !== "kaspa") throw new Error("bad prefix");
  const addressU5: number[] = [];
  for (const ch of body) {
    const v = KASPA_REV[ch.charCodeAt(0)] ?? 100;
    if (v === 100) throw new Error("bad charset");
    addressU5.push(v);
  }
  if (addressU5.length < 9) throw new Error("too short");
  const splitAt = addressU5.length - 8;
  const payloadU5 = addressU5.slice(0, splitAt);
  const checksumU5 = addressU5.slice(splitAt);
  const chkBytes = [0, 0, 0, ...kaspaConv5to8(checksumU5)];
  const fivePrefix = [...prefix].map((c) => c.charCodeAt(0) & 0x1f);
  const expected = kaspaPolymod([
    ...fivePrefix,
    0,
    ...payloadU5,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
  ]);
  let actual = 0n;
  for (const b of chkBytes) actual = (actual << 8n) | BigInt(b);
  if (expected !== actual) throw new Error("bad checksum");
  const payloadU8 = kaspaConv5to8(payloadU5);
  const version = payloadU8[0]! as 0 | 1 | 8;
  return { version, payload: Uint8Array.from(payloadU8.slice(1)) };
}

/**
 * Validate Filecoin mainnet address checksum for f0–f4.
 * f0 (ID): decimal digits after protocol.
 * f1/f2/f3: base32 payload+checksum.
 * f4: delegated (namespace + subaddress) base32.
 */
function validateFilecoinAddress(address: string): boolean {
  const a = address.trim().toLowerCase();
  if (!/^f[0-4]/.test(a)) return false;
  const protocol = Number(a[1]);
  const rest = a.slice(2);

  if (protocol === 0) {
    // ID address: f0 + decimal
    return /^\d+$/.test(rest) && rest.length > 0 && rest.length <= 20;
  }

  // f1/f2/f3/f4 — base32 body with 4-byte checksum suffix
  try {
    const decoded = filecoinBase32Decode(rest);
    if (decoded.length < 5) return false;
    const payload = decoded.slice(0, -4);
    const checksum = decoded.slice(-4);

    if (protocol === 1 || protocol === 2) {
      if (payload.length !== 20) return false;
    } else if (protocol === 3) {
      if (payload.length !== 48) return false;
    } else if (protocol === 4) {
      // delegated: varint namespace + subaddress (min 1 byte)
      if (payload.length < 2) return false;
    }

    const expected = blake2b(
      new Uint8Array([protocol, ...payload]),
      { dkLen: 4 },
    );
    for (let i = 0; i < 4; i++) {
      if (expected[i] !== checksum[i]) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function filecoinBase32Decode(str: string): Uint8Array {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of str) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error("bad base32");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

