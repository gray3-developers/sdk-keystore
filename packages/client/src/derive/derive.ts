import { HDKey } from "@scure/bip32";
import * as bip39 from "@scure/bip39";
import { wordlist as bip39Wordlist } from "@scure/bip39/wordlists/english";
import { keccak_256, sha3_256 } from "@noble/hashes/sha3";
import { sha256 } from "@noble/hashes/sha256";
import { sha512, sha512_256 } from "@noble/hashes/sha512";
import { ripemd160 } from "@noble/hashes/ripemd160";
import { blake2b } from "@noble/hashes/blake2b";
import { hmac } from "@noble/hashes/hmac";
import { secp256k1 } from "@noble/curves/secp256k1";
import { ed25519 } from "@noble/curves/ed25519";
import { base32nopad, base58, base58xrp, bech32 } from "@scure/base";
import { toBech32 } from "@cosmjs/encoding";
import {
  cryptoWaitReady,
  encodeAddress,
  keyExtractPath,
  keyFromPath,
  mnemonicToMiniSecret,
  sr25519PairFromSeed,
  sr25519Sign,
  sr25519Verify,
} from "@polkadot/util-crypto";
import { RistrettoPoint } from "@noble/curves/ed25519";
import {
  GrayError,
  getChain,
  requireChain,
  type ChainFamily,
  type GrayChainId,
} from "@gray3/core";
import { c32address } from "c32check";
import { bytesToHex, concatBytes, hexToBytes } from "../util.js";
import { platformRuntime } from "../platform/runtime.js";
import {
  cardanoAddressFromKeys,
  cardanoKeyFromBytes,
  deriveCardanoAccountKeys,
} from "./cardano.js";
import {
  DEFAULT_GRAM_WALLET_VERSION,
  gramAddressForVersion,
  type GramWalletVersion,
} from "./gram-wallet.js";
import {
  deriveMoneroKeysFromSeed,
  moneroKeysFromSpendSecret,
} from "./monero.js";

export type { GramWalletVersion, GramWalletAddresses } from "./gram-wallet.js";
export { MONERO_HD_COIN_TYPE, moneroBip39Path } from "./monero.js";
export {
  isValidMoneroAddressFormat,
  decodeMoneroAddress,
  deriveMoneroKeysFromSeed,
  deriveMoneroSubaddress,
  moneroKeysFromSpendSecret,
  moneroKeysToHex,
} from "./monero.js";
export {
  DEFAULT_GRAM_WALLET_VERSION,
  gramWalletAddresses,
  gramAddressForVersion,
  matchGramWalletVersion,
  toNonBounceable,
} from "./gram-wallet.js";

/** Polkadot mainnet SS58 prefix. */
export const POLKADOT_SS58_PREFIX = 0;
export const BITTENSOR_SS58_PREFIX = 42;
export const COSMOS_BECH32_PREFIX = "cosmos";
export const COSMOS_HD_COIN_TYPE = 118;
export const ALGORAND_HD_COIN_TYPE = 283;

let polkadotCryptoReady = false;
let polkadotCryptoPromise: Promise<boolean> | null = null;

/** Initialize @polkadot WASM/asm crypto (call once before Polkadot derive/sign). */
export async function ensurePolkadotCrypto(): Promise<void> {
  if (polkadotCryptoReady) return;
  if (!polkadotCryptoPromise) {
    polkadotCryptoPromise = platformRuntime()
      .initPolkadot()
      .then(() => cryptoWaitReady())
      .then(
        (ok) => {
          polkadotCryptoReady = ok;
          return ok;
        },
        () => false,
      );
  }
  const ok = await polkadotCryptoPromise;
  if (!ok) {
    polkadotCryptoPromise = null;
    throw new GrayError({
      code: "unsupported_capability",
      message:
        "Polkadot sr25519 crypto failed to initialise (WebAssembly blocked? Chrome extensions need CSP 'wasm-unsafe-eval')",
    });
  }
}

/**
 * Rebuild an sr25519 keypair from a 64-byte polkadot.js secret key
 * (`key(32) ‖ nonce(32)`, key in schnorrkel "ed25519 bytes" form = scalar·8).
 * Public key = (LE(key) / 8)·B on Ristretto255; verified by a sign/verify round-trip.
 */
export function sr25519PairFromSecretKey(secretKey: Uint8Array): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  assertPolkadotCrypto();
  if (secretKey.length !== 64) {
    throw new GrayError({
      code: "invalid_argument",
      message: "sr25519 secret key must be 64 bytes (key ‖ nonce)",
    });
  }
  let k = 0n;
  for (let i = 31; i >= 0; i--) k = (k << 8n) + BigInt(secretKey[i]!);
  const scalar = (k >> 3n) % ed25519.CURVE.n;
  if ((k & 7n) !== 0n || scalar === 0n) {
    throw new GrayError({
      code: "invalid_argument",
      message:
        "Unsupported sr25519 secret key encoding — expected polkadot.js 64-byte secretKey",
    });
  }
  const publicKey = RistrettoPoint.BASE.multiply(scalar).toRawBytes();
  const pair = { publicKey, secretKey: new Uint8Array(secretKey) };
  const probe = new TextEncoder().encode("gray-sr25519-keycheck");
  if (!sr25519Verify(probe, sr25519Sign(probe, pair), publicKey)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "sr25519 secret key failed self-verification",
    });
  }
  return pair;
}

function assertPolkadotCrypto(): void {
  if (!polkadotCryptoReady) {
    throw new GrayError({
      code: "internal",
      message:
        "Polkadot crypto not ready — await ensurePolkadotCrypto() before derive/sign",
      httpStatus: 500,
    });
  }
}

export type DerivedKey = {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  address: string;
  path: string;
  family: ChainFamily;
};

export function defaultPath(chainId: GrayChainId, index: number): string {
  const chain = requireChain(chainId);
  switch (chain.family) {
    case "evm":
      return `m/44'/60'/0'/0/${index}`;
    case "solana":
      return `m/44'/501'/${index}'/0'`;
    case "tron":
      return `m/44'/195'/0'/0/${index}`;
    case "sui":
      return `m/44'/784'/${index}'/0'/0'`;
    case "aptos":
    case "movement":
      return `m/44'/637'/${index}'/0'/0'`;
    case "near":
      // Ledger / NEAR SLIP-44 coin type 397 — hardened account index
      return `m/44'/397'/${index}'`;
    case "stellar":
      // SLIP-44 coin type 148 — hardened account index
      return `m/44'/148'/${index}'`;
    case "hedera":
      // SLIP-44 coin type 3030 — ECDSA secp256k1 → Hedera EVM alias address
      return `m/44'/3030'/0'/0/${index}`;
    case "gram":
      // SLIP-44 coin type 607 — TON / Gram Wallet V4
      return `m/44'/607'/${index}'`;
    case "polkadot":
      // Polkadot.js soft path (sr25519). Display form: //N
      return `//${index}`;
    case "bittensor":
      // Same soft path as Polkadot.js; SS58 prefix 42 on encode.
      return `//${index}`;
    case "cosmos":
      // SLIP-44 coin type 118 — Cosmos Hub
      return `m/44'/118'/0'/0/${index}`;
    case "algorand":
      // SLIP-44 coin type 283 — ed25519 SLIP-0010 (all hardened)
      return `m/44'/283'/0'/0'/${index}'`;
    case "kaspa":
      // SLIP-44 coin type 111111 — secp256k1 BIP32
      return `m/44'/111111'/0'/0/${index}`;
    case "filecoin":
      // SLIP-44 coin type 461 — secp256k1 BIP32 (f1 address)
      return `m/44'/461'/0'/0/${index}`;
    case "vechain":
      // SLIP-44 coin type 818 — secp256k1 BIP32 (EVM-style 0x address)
      return `m/44'/818'/0'/0/${index}`;
    case "stacks":
      // SLIP-44 coin type 5757 — secp256k1 BIP32 (SP… c32check)
      return `m/44'/5757'/0'/0/${index}`;
    case "cardano":
      // CIP-1852 / SLIP-44 coin type 1815 — Shelley payment path
      return `m/1852'/1815'/0'/0/${index}`;
    case "xrpl":
      // SLIP-44 coin type 144 — secp256k1 BIP32 (matches xrpl.js Wallet.fromMnemonic default)
      return `m/44'/144'/0'/0/${index}`;
    case "monero":
      // Cake BIP-39 Monero — account slot (see derive/monero.ts)
      return `m/44'/128'/${index}'/0/0`;
    case "utxo":
      return utxoPath(chainId, index);
    default: {
      const _exhaustive: never = chain.family;
      throw new GrayError({
        code: "unsupported_capability",
        message: `No default path for family ${_exhaustive}`,
      });
    }
  }
}

/**
 * Pull a display account / address index from a BIP-32 or substrate path.
 * - `m/44'/60'/0'/0/5` → 5
 * - `m/44'/501'/2'/0'` → 2
 * - `m/44'/784'/3'/0'/0'` → 3
 * - `//7` → 7
 */
export function parseIndexFromPath(path: string): number {
  const trimmed = path.trim();
  if (trimmed.startsWith("//")) {
    const n = Number.parseInt(trimmed.slice(2), 10);
    return Number.isFinite(n) ? n : 0;
  }
  const parts = trimmed.replace(/^m\/?/, "").split("/").filter(Boolean);
  const nums: number[] = [];
  for (const part of parts) {
    const m = /^(\d+)'?$/.exec(part);
    if (m?.[1]) nums.push(Number(m[1]));
  }
  if (nums.length === 0) return 0;
  // Solana-style: purpose/coin/account/change
  if (nums.length === 4) return nums[2]!;
  // Sui/Aptos-style: purpose/coin/account/0'/0'
  if (nums.length >= 5) {
    const last = nums[nums.length - 1]!;
    const prev = nums[nums.length - 2]!;
    if (last === 0 && prev === 0) return nums[2]!;
    return last;
  }
  // Near/Stellar/Gram: purpose/coin/account
  return nums[nums.length - 1]!;
}

/**
 * Resolve HD path + index for activate / derive.
 * - If `path` is set → path wins, `index` is ignored (metadata index parsed from path).
 * - Else → `index` (default 0) builds the chain's default path.
 */
export function resolveHdPlacement(input: {
  chainId: GrayChainId;
  index?: number;
  path?: string;
}): { path: string; index: number } {
  const custom = input.path?.trim();
  if (custom) {
    return { path: custom, index: parseIndexFromPath(custom) };
  }
  const index = input.index ?? 0;
  return { path: defaultPath(input.chainId, index), index };
}

function utxoPath(chainId: GrayChainId, index: number): string {
  switch (chainId) {
    case "litecoin":
      return `m/84'/2'/0'/0/${index}`;
    case "dogecoin":
      return `m/44'/3'/0'/0/${index}`;
    case "bitcoincash":
      return `m/44'/145'/0'/0/${index}`;
    case "dash":
      return `m/44'/5'/0'/0/${index}`;
    case "digibyte":
      return `m/44'/20'/0'/0/${index}`;
    case "ravencoin":
      return `m/44'/175'/0'/0/${index}`;
    case "zcash":
      return `m/44'/133'/0'/0/${index}`;
    case "ecash":
      return `m/44'/899'/0'/0/${index}`;
    case "bitcoin":
      return `m/84'/0'/0'/0/${index}`;
    default:
      throw new GrayError({
        code: "unsupported_capability",
        message: `No UTXO derivation configured for chain ${chainId}`,
      });
  }
}

export function deriveFromSeed(input: {
  seed: Uint8Array;
  chainId: GrayChainId;
  index?: number;
  path?: string;
  /**
   * Gram/TON only — wallet contract version.
   * Default `"w5"` (Wallet V5R1). Use `"v4r2"` for the older V4 address.
   */
  gramWalletVersion?: GramWalletVersion;
  /**
   * Polkadot / Bittensor / Cardano — BIP39 mnemonic required for correct
   * derivation (sr25519 soft path or Icarus CIP-1852 entropy).
   * When omitted, Substrate falls back to seed bytes; Cardano errors.
   */
  mnemonic?: string;
  /**
   * BIP-39 passphrase ("25th word") — applied to the Substrate mini-secret and
   * the Cardano Icarus root, like polkadot.js `///password` and CSL
   * `from_bip39_entropy(entropy, password)`. Empty/omitted = no passphrase.
   */
  bip39Passphrase?: string;
}): DerivedKey {
  const chain = requireChain(input.chainId);
  const { path } = resolveHdPlacement({
    chainId: input.chainId,
    ...(input.index !== undefined ? { index: input.index } : {}),
    ...(input.path !== undefined ? { path: input.path } : {}),
  });

  switch (chain.family) {
    case "evm":
      return deriveEvm(input.seed, path);
    case "tron":
      return deriveTron(input.seed, path);
    case "solana":
      return deriveEd25519(input.seed, path, "solana");
    case "near":
      return deriveEd25519(input.seed, path, "near");
    case "stellar":
      return deriveEd25519(input.seed, path, "stellar");
    case "hedera":
      return deriveHedera(input.seed, path);
    case "gram":
      return deriveGram(
        input.seed,
        path,
        input.gramWalletVersion ?? DEFAULT_GRAM_WALLET_VERSION,
      );
    case "polkadot":
      return deriveSubstrate({
        seed: input.seed,
        path,
        index: input.index ?? parseIndexFromPath(path),
        ss58Prefix: POLKADOT_SS58_PREFIX,
        family: "polkadot",
        ...(input.mnemonic ? { mnemonic: input.mnemonic } : {}),
        ...(input.bip39Passphrase ? { bip39Passphrase: input.bip39Passphrase } : {}),
      });
    case "bittensor":
      return deriveSubstrate({
        seed: input.seed,
        path,
        index: input.index ?? parseIndexFromPath(path),
        ss58Prefix: BITTENSOR_SS58_PREFIX,
        family: "bittensor",
        ...(input.mnemonic ? { mnemonic: input.mnemonic } : {}),
        ...(input.bip39Passphrase ? { bip39Passphrase: input.bip39Passphrase } : {}),
      });
    case "cosmos":
      return deriveCosmos(input.seed, path);
    case "algorand":
      return deriveAlgorand(input.seed, path);
    case "kaspa":
      return deriveKaspa(input.seed, path);
    case "filecoin":
      return deriveFilecoin(input.seed, path);
    case "vechain":
      return deriveVechain(input.seed, path);
    case "stacks":
      return deriveStacks(input.seed, path);
    case "cardano":
      return deriveCardano(path, input.mnemonic, input.bip39Passphrase);
    case "xrpl":
      return deriveXrpl(input.seed, path);
    case "monero":
      return deriveMonero(input.seed, path, input.index);
    case "sui":
    case "aptos":
    case "movement":
      return deriveEd25519(input.seed, path, chain.family, input.chainId);
    case "utxo":
      return deriveUtxo(input.seed, path, input.chainId);
    default: {
      const _exhaustive: never = chain.family;
      throw new GrayError({
        code: "unsupported_capability",
        message: `Client derive unsupported for ${_exhaustive}`,
      });
    }
  }
}

export function deriveFromPrivateKey(input: {
  privateKey: string;
  chainId: GrayChainId;
  /** Gram/TON only — default `"w5"`. */
  gramWalletVersion?: GramWalletVersion;
}): DerivedKey {
  const chain = requireChain(input.chainId);
  const raw = hexToBytes(input.privateKey);
  if (
    raw.length !== 32 &&
    !(
      (chain.family === "polkadot" || chain.family === "bittensor") &&
      raw.length === 64
    )
  ) {
    throw new GrayError({
      code: "invalid_argument",
      message:
        "Private key must be 32 bytes hex (or 64 for Substrate secretKey)",
    });
  }

  switch (chain.family) {
    case "evm": {
      const pub = secp256k1.getPublicKey(raw, false).slice(1);
      const hash = keccak_256(pub);
      return {
        privateKey: raw,
        publicKey: pub,
        address: checksumEvm("0x" + bytesToHex(hash.slice(-20))),
        path: "imported",
        family: "evm",
      };
    }
    case "tron": {
      const pub = secp256k1.getPublicKey(raw, false).slice(1);
      const hash = keccak_256(pub);
      return {
        privateKey: raw,
        publicKey: pub,
        address: evmHexToTron("0x" + bytesToHex(hash.slice(-20))),
        path: "imported",
        family: "tron",
      };
    }
    case "solana": {
      const pub = ed25519.getPublicKey(raw);
      return {
        privateKey: raw,
        publicKey: pub,
        address: base58.encode(pub),
        path: "imported",
        family: "solana",
      };
    }
    case "near": {
      const pub = ed25519.getPublicKey(raw);
      return {
        privateKey: raw,
        publicKey: pub,
        address: bytesToHex(pub), // implicit account id
        path: "imported",
        family: "near",
      };
    }
    case "stellar": {
      const pub = ed25519.getPublicKey(raw);
      return {
        privateKey: raw,
        publicKey: pub,
        address: stellarAddress(pub),
        path: "imported",
        family: "stellar",
      };
    }
    case "hedera": {
      const pub = secp256k1.getPublicKey(raw, false).slice(1);
      const hash = keccak_256(pub);
      return {
        privateKey: raw,
        publicKey: pub,
        address: checksumEvm("0x" + bytesToHex(hash.slice(-20))),
        path: "imported",
        family: "hedera",
      };
    }
    case "gram": {
      if (raw.length !== 32) {
        throw new GrayError({ code: "invalid_argument", message: "Gram private key must be a 32-byte ed25519 seed" });
      }
      const publicKey = ed25519.getPublicKey(raw);
      const version =
        input.gramWalletVersion ?? DEFAULT_GRAM_WALLET_VERSION;
      return {
        privateKey: raw,
        publicKey,
        address: gramAddressForVersion(publicKey, version),
        path: "imported",
        family: "gram",
      };
    }
    case "polkadot":
    case "bittensor": {
      assertPolkadotCrypto();
      const pair =
        raw.length === 64
          ? sr25519PairFromSecretKey(raw)
          : sr25519PairFromSeed(raw);
      const publicKey = new Uint8Array(pair.publicKey);
      const secretKey = new Uint8Array(pair.secretKey);
      const ss58 =
        chain.family === "bittensor"
          ? BITTENSOR_SS58_PREFIX
          : POLKADOT_SS58_PREFIX;
      return {
        privateKey: secretKey,
        publicKey,
        address: encodeAddress(publicKey, ss58),
        path: "imported",
        family: chain.family,
      };
    }
    case "cosmos": {
      const pub = secp256k1.getPublicKey(raw, true);
      return {
        privateKey: raw,
        publicKey: pub,
        address: cosmosAddressFromPub(pub),
        path: "imported",
        family: "cosmos",
      };
    }
    case "algorand": {
      const pub = ed25519.getPublicKey(raw);
      return {
        privateKey: raw,
        publicKey: pub,
        address: algorandAddressFromPub(pub),
        path: "imported",
        family: "algorand",
      };
    }
    case "kaspa": {
      const pub = secp256k1.getPublicKey(raw, true);
      return {
        privateKey: raw,
        publicKey: pub,
        address: kaspaAddressFromPub(pub),
        path: "imported",
        family: "kaspa",
      };
    }
    case "filecoin": {
      const pub = secp256k1.getPublicKey(raw, true);
      return {
        privateKey: raw,
        publicKey: pub,
        address: filecoinAddressFromPub(pub),
        path: "imported",
        family: "filecoin",
      };
    }
    case "vechain": {
      const pub = secp256k1.getPublicKey(raw, false).slice(1);
      const hash = keccak_256(pub);
      return {
        privateKey: raw,
        publicKey: pub,
        address: checksumEvm("0x" + bytesToHex(hash.slice(-20))),
        path: "imported",
        family: "vechain",
      };
    }
    case "stacks": {
      const pub = secp256k1.getPublicKey(raw, true);
      return {
        privateKey: raw,
        publicKey: pub,
        address: stacksAddressFromPub(pub),
        path: "imported",
        family: "stacks",
      };
    }
    case "cardano": {
      return deriveCardanoFromPrivateKey(raw);
    }
    case "xrpl": {
      const pub = secp256k1.getPublicKey(raw, true);
      return {
        privateKey: raw,
        publicKey: pub,
        address: xrplAddressFromPub(pub),
        path: "imported",
        family: "xrpl",
      };
    }
    case "monero": {
      return deriveMoneroFromPrivateKey(raw);
    }
    case "sui":
    case "aptos":
    case "movement": {
      const pub = ed25519.getPublicKey(raw);
      return {
        privateKey: raw,
        publicKey: pub,
        address: moveAddress(pub, input.chainId),
        path: "imported",
        family: chain.family,
      };
    }
    case "utxo": {
      const pub = secp256k1.getPublicKey(raw, true);
      return {
        privateKey: raw,
        publicKey: pub,
        address: utxoAddressFromPub(pub, input.chainId),
        path: "imported",
        family: "utxo",
      };
    }
    default: {
      const _exhaustive: never = chain.family;
      throw new GrayError({
        code: "unsupported_capability",
        message: `Import unsupported for ${_exhaustive}`,
      });
    }
  }
}

function deriveEvm(seed: Uint8Array, path: string): DerivedKey {
  const root = HDKey.fromMasterSeed(seed);
  const child = root.derive(path);
  if (!child.privateKey) {
    throw new GrayError({
      code: "internal",
      message: "HD derive produced no private key",
      httpStatus: 500,
    });
  }
  const pub = secp256k1.getPublicKey(child.privateKey, false).slice(1);
  const hash = keccak_256(pub);
  return {
    privateKey: new Uint8Array(child.privateKey),
    publicKey: pub,
    address: checksumEvm("0x" + bytesToHex(hash.slice(-20))),
    path,
    family: "evm",
  };
}

/** Hedera ECDSA — same address bytes as EVM (HIP-32 / EVM alias). */
function deriveHedera(seed: Uint8Array, path: string): DerivedKey {
  const evm = deriveEvm(seed, path);
  return { ...evm, family: "hedera" };
}

/** Cosmos Hub — secp256k1 compressed → SHA256 → RIPEMD160 → bech32 `cosmos`. */
function deriveCosmos(seed: Uint8Array, path: string): DerivedKey {
  const root = HDKey.fromMasterSeed(seed);
  const child = root.derive(path);
  if (!child.privateKey) {
    throw new GrayError({
      code: "internal",
      message: "HD derive produced no private key",
      httpStatus: 500,
    });
  }
  const privateKey = new Uint8Array(child.privateKey);
  const publicKey = secp256k1.getPublicKey(privateKey, true);
  return {
    privateKey,
    publicKey,
    address: cosmosAddressFromPub(publicKey),
    path,
    family: "cosmos",
  };
}

function cosmosAddressFromPub(compressedPub: Uint8Array): string {
  const hash = ripemd160(sha256(compressedPub));
  return toBech32(COSMOS_BECH32_PREFIX, hash);
}

/** Algorand — ed25519 SLIP-10 derivation, checksummed base32 address. */
function deriveAlgorand(seed: Uint8Array, path: string): DerivedKey {
  const privateKey = slip10Ed25519(seed, path);
  const publicKey = ed25519.getPublicKey(privateKey);
  return {
    privateKey,
    publicKey,
    address: algorandAddressFromPub(publicKey),
    path,
    family: "algorand",
  };
}

/**
 * Algorand address from 32-byte ed25519 public key.
 * Address = base32(pubkey || SHA512/256(pubkey)[-4:]).
 */
function algorandAddressFromPub(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Algorand public key must be 32 bytes",
    });
  }
  const checksum = sha512_256(publicKey).slice(-4);
  const combined = new Uint8Array(36);
  combined.set(publicKey, 0);
  combined.set(checksum, 32);
  return base32Encode(combined);
}

/** Kaspa — secp256k1 BIP32, Schnorr x-only bech32 address (`kaspa:`). */
function deriveKaspa(seed: Uint8Array, path: string): DerivedKey {
  const root = HDKey.fromMasterSeed(seed);
  const child = root.derive(path);
  if (!child.privateKey) {
    throw new GrayError({
      code: "internal",
      message: "HD derive produced no private key",
      httpStatus: 500,
    });
  }
  const privateKey = new Uint8Array(child.privateKey);
  const publicKey = secp256k1.getPublicKey(privateKey, true);
  return {
    privateKey,
    publicKey,
    address: kaspaAddressFromPub(publicKey),
    path,
    family: "kaspa",
  };
}

/**
 * Kaspa address from compressed secp256k1 public key (x-only Schnorr, version 0).
 * CashAddr-style bech32 with prefix `kaspa:` and polymod checksum.
 */
function kaspaAddressFromPub(compressedPub: Uint8Array): string {
  let xonly: Uint8Array;
  if (
    compressedPub.length === 33 &&
    (compressedPub[0] === 0x02 || compressedPub[0] === 0x03)
  ) {
    xonly = compressedPub.slice(1);
  } else if (compressedPub.length === 32) {
    xonly = compressedPub;
  } else {
    throw new GrayError({
      code: "invalid_argument",
      message: "Kaspa public key must be 32 (x-only) or 33 (compressed) bytes",
    });
  }
  return encodeKaspaBech32(xonly, 0);
}

/** Filecoin — secp256k1 BIP32, f1 address (blake2b-160 → base32). */
function deriveFilecoin(seed: Uint8Array, path: string): DerivedKey {
  const root = HDKey.fromMasterSeed(seed);
  const child = root.derive(path);
  if (!child.privateKey) {
    throw new GrayError({
      code: "internal",
      message: "HD derive produced no private key",
      httpStatus: 500,
    });
  }
  const privateKey = new Uint8Array(child.privateKey);
  // Uncompressed pubkey (65 bytes) is what Filecoin f1 expects for blake2b payload.
  const publicKey = secp256k1.getPublicKey(privateKey, false);
  return {
    privateKey,
    publicKey: secp256k1.getPublicKey(privateKey, true),
    address: filecoinAddressFromPub(publicKey),
    path,
    family: "filecoin",
  };
}

/** VeChain — secp256k1 BIP32, EVM-style 0x address (EIP-55). Same crypto as Ethereum, own family. */
function deriveVechain(seed: Uint8Array, path: string): DerivedKey {
  const root = HDKey.fromMasterSeed(seed);
  const child = root.derive(path);
  if (!child.privateKey) {
    throw new GrayError({
      code: "internal",
      message: "HD derive produced no private key",
      httpStatus: 500,
    });
  }
  const privateKey = new Uint8Array(child.privateKey);
  const pub = secp256k1.getPublicKey(privateKey, false).slice(1);
  const hash = keccak_256(pub);
  return {
    privateKey,
    publicKey: pub,
    address: checksumEvm("0x" + bytesToHex(hash.slice(-20))),
    path,
    family: "vechain",
  };
}

/** Stacks — secp256k1 BIP32, SP… c32check (version 22). */
function deriveStacks(seed: Uint8Array, path: string): DerivedKey {
  const root = HDKey.fromMasterSeed(seed);
  const child = root.derive(path);
  if (!child.privateKey) {
    throw new GrayError({
      code: "internal",
      message: "HD derive produced no private key",
      httpStatus: 500,
    });
  }
  const privateKey = new Uint8Array(child.privateKey);
  const publicKey = secp256k1.getPublicKey(privateKey, true);
  return {
    privateKey,
    publicKey,
    address: stacksAddressFromPub(publicKey),
    path,
    family: "stacks",
  };
}

/**
 * Stacks SP… address from compressed secp256k1 public key.
 * hash160(pubkey) → c32check version 22 (MainnetSingleSig).
 */
function stacksAddressFromPub(compressedPub: Uint8Array): string {
  const hash = ripemd160(sha256(compressedPub));
  return c32address(22, bytesToHex(hash));
}

/** XRPL — secp256k1 BIP32, classic r… address (matches xrpl.js soft path). */
function deriveXrpl(seed: Uint8Array, path: string): DerivedKey {
  const root = HDKey.fromMasterSeed(seed);
  const child = root.derive(path);
  if (!child.privateKey) {
    throw new GrayError({
      code: "internal",
      message: "HD derive produced no private key",
      httpStatus: 500,
    });
  }
  const privateKey = new Uint8Array(child.privateKey);
  const publicKey = secp256k1.getPublicKey(privateKey, true);
  return {
    privateKey,
    publicKey,
    address: xrplAddressFromPub(publicKey),
    path,
    family: "xrpl",
  };
}

/**
 * Monero — Cake BIP-39 BIP32 path → spend/view keys.
 * Path is used for derive (`m/44'/128'/{account}'/0/0`); index fills default path.
 */
function deriveMonero(
  seed: Uint8Array,
  path: string,
  index?: number,
): DerivedKey {
  const resolved =
    path.trim() ||
    `m/44'/128'/${Math.max(0, Math.floor(index ?? 0))}'/0/0`;
  const keys = deriveMoneroKeysFromSeed(seed, resolved);
  return {
    privateKey: keys.privateSpendKey,
    publicKey: keys.publicSpendKey,
    address: keys.primaryAddress,
    path: resolved,
    family: "monero",
  };
}

function deriveMoneroFromPrivateKey(raw: Uint8Array): DerivedKey {
  const keys = moneroKeysFromSpendSecret(raw);
  return {
    privateKey: keys.privateSpendKey,
    publicKey: keys.publicSpendKey,
    address: keys.primaryAddress,
    path: "imported",
    family: "monero",
  };
}

/**
 * Classic r… address from compressed secp256k1 public key.
 * AccountID = RIPEMD160(SHA256(pubkey)) → base58check (ripple alphabet).
 */
function xrplAddressFromPub(compressedPub: Uint8Array): string {
  const payload = concatBytes(Uint8Array.of(0x00), ripemd160(sha256(compressedPub)));
  return base58xrp.encode(concatBytes(payload, sha256(sha256(payload)).subarray(0, 4)));
}

/** CRC16-XModem, as used by Stellar StrKey. */
function crc16Xmodem(data: Uint8Array): number {
  let crc = 0;
  for (const byte of data) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

/** Stellar StrKey account id (G…): base32(version 6<<3 ‖ pubkey ‖ crc16 LE). */
export function stellarAddress(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) {
    throw new GrayError({ code: "invalid_argument", message: "Stellar public key must be 32 bytes" });
  }
  const body = concatBytes(Uint8Array.of(6 << 3), publicKey);
  const crc = crc16Xmodem(body);
  return base32nopad.encode(concatBytes(body, Uint8Array.of(crc & 0xff, crc >> 8)));
}

/**
 * Cardano Shelley — CIP-1852 Icarus from BIP39 entropy.
 * Path display: m/1852'/1815'/0'/0/i — payment role 0 + stake role 2/0
 * → base addr1… (Yoroi/Eternl). Requires mnemonic (not BIP39 seed).
 */
function deriveCardano(
  path: string,
  mnemonic?: string,
  bip39Passphrase?: string,
): DerivedKey {
  if (!mnemonic?.trim()) {
    throw new GrayError({
      code: "invalid_argument",
      message:
        "Cardano CIP-1852 derive requires BIP39 mnemonic (Icarus entropy, not PBKDF2 seed)",
    });
  }
  const normalized = mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
  if (!bip39.validateMnemonic(normalized, bip39Wordlist)) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Invalid BIP-39 mnemonic for Cardano derive",
    });
  }
  const entropy = bip39.mnemonicToEntropy(normalized, bip39Wordlist);
  const { payment, stake } = deriveCardanoAccountKeys({
    entropy,
    passphrase: bip39Passphrase ? new TextEncoder().encode(bip39Passphrase.normalize("NFKD")) : new Uint8Array(),
    index: parseIndexFromPath(path),
  });
  return {
    privateKey: payment.extended,
    publicKey: payment.publicKey,
    address: cardanoAddressFromKeys(payment.publicKey, stake.publicKey),
    path,
    family: "cardano",
  };
}

/** Imported Cardano payment key → enterprise addr1v… (no stake credential). */
function deriveCardanoFromPrivateKey(raw: Uint8Array): DerivedKey {
  const key = cardanoKeyFromBytes(raw);
  return {
    privateKey: raw,
    publicKey: key.publicKey,
    address: cardanoAddressFromKeys(key.publicKey),
    path: "imported",
    family: "cardano",
  };
}

/**
 * Filecoin f1 address from secp256k1 public key.
 * Payload = blake2b-160(pubkey); checksum = blake2b-32(0x01 || payload).
 */
function filecoinAddressFromPub(publicKey: Uint8Array): string {
  let pub = publicKey;
  if (pub.length === 33) {
    // Expand compressed → uncompressed for address hash (Filecoin convention).
    pub = secp256k1.ProjectivePoint.fromHex(bytesToHex(pub)).toRawBytes(false);
  }
  if (pub.length !== 65) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Filecoin public key must be 33 (compressed) or 65 (uncompressed) bytes",
    });
  }
  const payload = blake2b(pub, { dkLen: 20 });
  const protocol = 1;
  const checksum = blake2b(
    new Uint8Array([protocol, ...payload]),
    { dkLen: 4 },
  );
  const encoded = filecoinBase32(new Uint8Array([...payload, ...checksum]));
  return `f${protocol}${encoded}`;
}

/** lowercase RFC4648 base32 without padding (Filecoin alphabet). */
function filecoinBase32(data: Uint8Array): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of data) {
    value = (value << 8) | byte;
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

const KASPA_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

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

function encodeKaspaBech32(payload: Uint8Array, version: number): string {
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

/** Gram / TON — default W5 (V5R1); pass `"v4r2"` for legacy V4 address. */
function deriveGram(
  seed: Uint8Array,
  path: string,
  version: GramWalletVersion,
): DerivedKey {
  const privateKey = slip10Ed25519(seed, path);
  const publicKey = ed25519.getPublicKey(privateKey);
  return {
    privateKey,
    publicKey,
    address: gramAddressForVersion(publicKey, version),
    path,
    family: "gram",
  };
}

/**
 * Substrate (Polkadot / Bittensor) — sr25519 soft derivation from mnemonic
 * (`mnemonic//index`), matching Polkadot.js. Path display is `//{index}`.
 */
function deriveSubstrate(input: {
  seed: Uint8Array;
  path: string;
  index: number;
  mnemonic?: string;
  bip39Passphrase?: string;
  ss58Prefix: number;
  family: "polkadot" | "bittensor";
}): DerivedKey {
  assertPolkadotCrypto();
  let index = input.index;
  if (input.path.startsWith("//")) {
    const raw = input.path.slice(2);
    const n = Number(raw);
    if (!/^\d+$/.test(raw) || !Number.isInteger(n) || n > 0x7fff_ffff) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Substrate path must be //<index>, got "${input.path}"`,
      });
    }
    index = n;
  }
  if (!Number.isInteger(index) || index < 0) {
    throw new GrayError({
      code: "invalid_argument",
      message: "Substrate account index must be a non-negative integer",
    });
  }

  if (input.mnemonic?.trim()) {
    const miniSecret = mnemonicToMiniSecret(
      input.mnemonic.trim(),
      input.bip39Passphrase ?? "",
    );
    const root = sr25519PairFromSeed(miniSecret);
    const { path } = keyExtractPath(`//${index}`);
    const pair = keyFromPath(root, path, "sr25519");
    return {
      privateKey: new Uint8Array(pair.secretKey),
      publicKey: pair.publicKey,
      address: encodeAddress(pair.publicKey, input.ss58Prefix),
      path: `//${index}`,
      family: input.family,
    };
  }

  // Seed-only fallback (imported snapshots without mnemonic phrase).
  const mini = input.seed.slice(0, 32);
  const pair = sr25519PairFromSeed(mini);
  return {
    privateKey: new Uint8Array(pair.secretKey),
    publicKey: pair.publicKey,
    address: encodeAddress(pair.publicKey, input.ss58Prefix),
    path: input.path || `//${index}`,
    family: input.family,
  };
}

function deriveTron(seed: Uint8Array, path: string): DerivedKey {
  const evm = deriveEvm(seed, path);
  return { ...evm, address: evmHexToTron(evm.address), family: "tron" };
}

function slip10Ed25519(seed: Uint8Array, path: string): Uint8Array {
  let I = hmac(sha512, new TextEncoder().encode("ed25519 seed"), seed);
  let key = I.slice(0, 32);
  let chainCode = I.slice(32);

  const parts = path.replace(/^m\/?/, "").split("/").filter(Boolean);
  for (const part of parts) {
    const hardened = part.endsWith("'") || part.endsWith("h");
    const indexStr = hardened ? part.slice(0, -1) : part;
    const index = Number.parseInt(indexStr, 10);
    if (!Number.isFinite(index) || index < 0) {
      throw new GrayError({
        code: "invalid_argument",
        message: `Invalid HD path segment: ${part}`,
      });
    }
    if (!hardened) {
      throw new GrayError({
        code: "invalid_argument",
        message: "SLIP-0010 ed25519 only supports hardened derivation",
      });
    }
    const data = new Uint8Array(1 + 32 + 4);
    data[0] = 0x00;
    data.set(key, 1);
    new DataView(data.buffer).setUint32(33, (index | 0x80000000) >>> 0, false);
    I = hmac(sha512, chainCode, data);
    key = I.slice(0, 32);
    chainCode = I.slice(32);
  }
  return key;
}

function deriveEd25519(
  seed: Uint8Array,
  path: string,
  family: "solana" | "sui" | "aptos" | "movement" | "near" | "stellar",
  chainId?: GrayChainId,
): DerivedKey {
  const privateKey = slip10Ed25519(seed, path);
  const publicKey = ed25519.getPublicKey(privateKey);
  let address: string;
  if (family === "solana") {
    address = base58.encode(publicKey);
  } else if (family === "near") {
    // Implicit account = hex of ed25519 public key (64 lowercase hex, no 0x)
    address = bytesToHex(publicKey);
  } else if (family === "stellar") {
    address = stellarAddress(publicKey);
  } else {
    address = moveAddress(publicKey, chainId ?? (family as GrayChainId));
  }
  return { privateKey, publicKey, address, path, family };
}

function deriveUtxo(
  seed: Uint8Array,
  path: string,
  chainId: GrayChainId,
): DerivedKey {
  const root = HDKey.fromMasterSeed(seed);
  const child = root.derive(path);
  if (!child.privateKey) {
    throw new GrayError({
      code: "internal",
      message: "HD derive produced no private key",
      httpStatus: 500,
    });
  }
  const publicKey = secp256k1.getPublicKey(child.privateKey, true);
  return {
    privateKey: new Uint8Array(child.privateKey),
    publicKey,
    address: utxoAddressFromPub(publicKey, chainId),
    path,
    family: "utxo",
  };
}

function moveAddress(publicKey: Uint8Array, chainId: GrayChainId): string {
  const family = requireChain(chainId).family;
  if (family === "sui") {
    const flagged = new Uint8Array(1 + publicKey.length);
    flagged[0] = 0x00;
    flagged.set(publicKey, 1);
    return "0x" + bytesToHex(blake2b(flagged, { dkLen: 32 }));
  }
  if (family !== "aptos" && family !== "movement") {
    throw new GrayError({
      code: "invalid_argument",
      message: `Not a Move chain: ${chainId}`,
    });
  }
  const buf = new Uint8Array(publicKey.length + 1);
  buf.set(publicKey);
  buf[publicKey.length] = 0x00;
  return "0x" + bytesToHex(sha3_256(buf));
}

function utxoAddressFromPub(
  publicKey: Uint8Array,
  chainId: GrayChainId,
): string {
  const h = ripemd160(sha256(publicKey));
  if (
    chainId === "dogecoin" ||
    chainId === "digibyte"
  ) {
    return base58Check(0x1e, h);
  }
  if (chainId === "dash") return base58Check(0x4c, h);
  if (chainId === "ravencoin") return base58Check(0x3c, h);
  if (chainId === "zcash") {
    const payload = new Uint8Array(22);
    payload[0] = 0x1c;
    payload[1] = 0xb8;
    payload.set(h, 2);
    const checksum = sha256(sha256(payload)).slice(0, 4);
    const full = new Uint8Array(26);
    full.set(payload);
    full.set(checksum, 22);
    return base58.encode(full);
  }
  if (chainId === "bitcoincash") return encodeCashAddr("bitcoincash", h);
  if (chainId === "ecash") return encodeCashAddr("ecash", h);
  if (chainId === "bitcoin" || chainId === "litecoin") {
    const words = bech32.toWords(h);
    return bech32.encode(chainId === "litecoin" ? "ltc" : "bc", [0, ...words]);
  }
  throw new GrayError({
    code: "unsupported_capability",
    message: `No UTXO address encoding configured for chain ${chainId}`,
  });
}

const CASHADDR_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/** CashAddr polymod (BCH / eCash). */
function cashAddrPolymod(values: number[]): bigint {
  const GENERATORS = [
    0x98f2bc8e61n,
    0x79b76d99e2n,
    0xf33e5fb3c4n,
    0xae2eabe2a8n,
    0x1e4f43e470n,
  ];
  let chk = 1n;
  for (const v of values) {
    const top = chk >> 35n;
    chk = ((chk & 0x07ffffffffn) << 5n) ^ BigInt(v);
    for (let i = 0; i < 5; i++) {
      if ((top >> BigInt(i)) & 1n) chk ^= GENERATORS[i]!;
    }
  }
  return chk;
}

function convertBits(
  data: number[],
  fromBits: number,
  toBits: number,
  pad: boolean,
): number[] {
  let acc = 0;
  let bits = 0;
  const ret: number[] = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }
  if (pad && bits > 0) {
    ret.push((acc << (toBits - bits)) & maxv);
  }
  return ret;
}

/**
 * Encode P2PKH CashAddr (`prefix:q…`) for Bitcoin Cash (`bitcoincash`) and eCash (`ecash`).
 */
export function encodeCashAddr(prefix: string, hash160: Uint8Array): string {
  // version byte 0 = P2PKH, 160-bit hash
  const payload8 = [0, ...hash160];
  const payload5 = convertBits(payload8, 8, 5, true);
  const prefixValues: number[] = [];
  for (const c of prefix) {
    prefixValues.push(c.charCodeAt(0) & 31);
  }
  const checksumInput = [...prefixValues, 0, ...payload5, 0, 0, 0, 0, 0, 0, 0, 0];
  const polymod = cashAddrPolymod(checksumInput) ^ 1n;
  const checksum: number[] = [];
  for (let i = 0; i < 8; i++) {
    checksum.push(Number((polymod >> BigInt(5 * (7 - i))) & 31n));
  }
  const combined = [...payload5, ...checksum];
  return `${prefix}:${combined.map((v) => CASHADDR_CHARSET[v]!).join("")}`;
}

/**
 * Decode and checksum-verify a CashAddr. Accepts `prefix:payload` or a bare
 * payload (the expected prefix is assumed). Mixed case is rejected.
 */
export function decodeCashAddr(
  address: string,
  expectedPrefix: string,
): { prefix: string; type: "p2pkh" | "p2sh"; hash: Uint8Array } {
  const trimmed = address.trim();
  if (trimmed !== trimmed.toLowerCase() && trimmed !== trimmed.toUpperCase()) {
    throw new Error("CashAddr must not be mixed case");
  }
  const lower = trimmed.toLowerCase();
  const sep = lower.lastIndexOf(":");
  const prefix = sep === -1 ? expectedPrefix : lower.slice(0, sep);
  const body = sep === -1 ? lower : lower.slice(sep + 1);
  if (prefix !== expectedPrefix) {
    throw new Error(`Expected CashAddr prefix "${expectedPrefix}:"`);
  }
  const values: number[] = [];
  for (const c of body) {
    const v = CASHADDR_CHARSET.indexOf(c);
    if (v === -1) throw new Error("Invalid CashAddr character");
    values.push(v);
  }
  if (values.length < 9) throw new Error("CashAddr too short");
  const prefixValues = [...prefix].map((c) => c.charCodeAt(0) & 31);
  if (cashAddrPolymod([...prefixValues, 0, ...values]) !== 1n) {
    throw new Error("Invalid CashAddr checksum");
  }
  const payload5 = values.slice(0, -8);
  const bytes: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const v of payload5) {
    acc = (acc << 5) | v;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
  }
  if (bits >= 5 || (acc & ((1 << bits) - 1)) !== 0) {
    throw new Error("Invalid CashAddr padding");
  }
  const version = bytes[0];
  const hash = Uint8Array.from(bytes.slice(1));
  if (version === undefined || (version & 0x07) !== 0 || hash.length !== 20) {
    throw new Error("Unsupported CashAddr hash size");
  }
  const typeBits = version >> 3;
  if (typeBits !== 0 && typeBits !== 1) throw new Error("Unsupported CashAddr type");
  return { prefix, type: typeBits === 0 ? "p2pkh" : "p2sh", hash };
}

function base58Check(version: number, hash160: Uint8Array): string {
  const payload = new Uint8Array(21);
  payload[0] = version;
  payload.set(hash160, 1);
  const checksum = sha256(sha256(payload)).slice(0, 4);
  const full = new Uint8Array(25);
  full.set(payload);
  full.set(checksum, 21);
  return base58.encode(full);
}

function evmHexToTron(evmAddress: string): string {
  const hex = evmAddress.replace(/^0x/i, "").toLowerCase();
  const payload = hexToBytes("41" + hex);
  const checksum = sha256(sha256(payload)).slice(0, 4);
  const full = new Uint8Array(payload.length + 4);
  full.set(payload);
  full.set(checksum, payload.length);
  return base58.encode(full);
}

export function checksumEvm(address: string): string {
  const addr = address.toLowerCase().replace(/^0x/, "");
  const hash = bytesToHex(keccak_256(new TextEncoder().encode(addr)));
  let out = "0x";
  for (let i = 0; i < addr.length; i++) {
    const ch = addr[i]!;
    out += Number.parseInt(hash[i]!, 16) >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}
