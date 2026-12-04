import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { isGrayError } from "@gray3/core";
import {
  PasswordKeyring,
  SCRYPT_N,
  assertScryptParams,
  deriveKeyFromPassword,
  fromHex,
  openSecret,
  sealSecret,
  timingSafeEqualStrings,
  toHex,
} from "./crypto.js";
import type { SecretEnvelope } from "./types.js";

const CTX = { walletId: "wal_test", kind: "mnemonic" };
const MNEMONIC_JSON =
  '{"v":1,"kind":"mnemonic","mnemonic":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"}';
const SALT = "000102030405060708090a0b0c0d0e0f";
const NONCE = "404142434445464748494a4b4c4d4e4f5051525354555657";
const BODY =
  "62d948b56339779884bb25cc9b747ba7b7acaeee06c5aacc0ba7ca82d14732692d965b9810c576d93a9d26c98f0f3ccb86a8ff2efe0d8985c1e046d1b790e1d233a13352a3f3731d2fedef0f8e7bdb6b1fed96c23600dfc2d9ac1bb6f45f1428119e7ef1a16d49e50dd1fe4318df6329ffa41b92efb14a481d8cd112e57e3abce93c32b6";

/** scrypt N=2^14 with AAD "gray-keystore:v2:wal_test:mnemonic". */
const V2_VECTOR: SecretEnvelope = {
  v: 2,
  kdf: "scrypt",
  salt: SALT,
  nonce: NONCE,
  N: 2 ** 14,
  r: 8,
  p: 1,
  ciphertext: BODY + "001f2da35b8f5480b33c66d6c32fd092",
};

const isCode = (code: string) => (e: unknown) => isGrayError(e) && e.code === code;

describe("scrypt", () => {
  it("matches the RFC 7914 test vector (N=16384, r=8, p=1)", () => {
    const key = deriveKeyFromPassword(
      "pleaseletmein",
      new TextEncoder().encode("SodiumChloride"),
      { N: 16384, r: 8, p: 1 },
    );
    assert.equal(
      toHex(key),
      "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2",
    );
  });

  it("clamps parameters (N 2^14..2^20 power of two, r ≤ 16, p ≤ 4, ≤ 1 GiB)", () => {
    for (const ok of [
      { N: 2 ** 14, r: 8, p: 1 },
      { N: 2 ** 20, r: 8, p: 1 },
      { N: 2 ** 14, r: 16, p: 4 },
    ]) {
      assert.doesNotThrow(() => assertScryptParams(ok));
    }
    for (const bad of [
      { N: 2 ** 13, r: 8, p: 1 },
      { N: 2 ** 21, r: 8, p: 1 },
      { N: 3 * 2 ** 14, r: 8, p: 1 },
      { N: 2 ** 14, r: 17, p: 1 },
      { N: 2 ** 14, r: 0, p: 1 },
      { N: 2 ** 14, r: 8, p: 5 },
      { N: 2 ** 20, r: 16, p: 1 },
      { N: 2 ** 14, r: 8.5, p: 1 },
    ]) {
      assert.throws(() => assertScryptParams(bad), isCode("invalid_argument"), JSON.stringify(bad));
    }
  });

  it("new envelopes default to N=2^17", () => {
    assert.equal(SCRYPT_N, 2 ** 17);
    const env = sealSecret("x", { mode: "password", password: "pin" }, CTX);
    assert.equal(env.v, 2);
    assert.equal(env.N, 2 ** 17);
    assert.equal(env.r, 8);
    assert.equal(env.p, 1);
  });

  it("refuses to open an envelope with tampered cost parameters", () => {
    assert.throws(
      () => openSecret({ ...V2_VECTOR, N: 2 ** 30 }, { mode: "password", password: "pin-1234" }, CTX),
      isCode("invalid_argument"),
    );
    assert.throws(
      () => openSecret({ ...V2_VECTOR, r: 64 }, { mode: "password", password: "pin-1234" }, CTX),
      isCode("invalid_argument"),
    );
  });
});

describe("envelopes", () => {
  it("refuses envelopes that are not v2", () => {
    const v1 = { ...V2_VECTOR, v: 1 } as unknown as SecretEnvelope;
    assert.throws(() => openSecret(v1, { mode: "password", password: "pin-1234" }, CTX), isCode("invalid_argument"));
  });

  it("opens the v2 vector only with the matching wallet id and kind", () => {
    const pw = { mode: "password" as const, password: "pin-1234" };
    assert.equal(openSecret(V2_VECTOR, pw, CTX), MNEMONIC_JSON);
    assert.throws(() => openSecret(V2_VECTOR, pw, { walletId: "wal_other", kind: "mnemonic" }), isCode("unauthorized"));
    assert.throws(() => openSecret(V2_VECTOR, pw, { walletId: "wal_test", kind: "private_key" }), isCode("unauthorized"));
  });

  it("v2 scrypt envelopes must carry N/r/p", () => {
    const { N: _n, ...noN } = V2_VECTOR;
    assert.throws(
      () => openSecret(noN as SecretEnvelope, { mode: "password", password: "pin-1234" }, CTX),
      isCode("invalid_argument"),
    );
  });

  it("password roundtrip; wrong password fails closed", () => {
    const env = sealSecret("secret", { mode: "password", password: "right" }, CTX);
    assert.equal(openSecret(env, { mode: "password", password: "right" }, CTX), "secret");
    assert.throws(
      () => openSecret(env, { mode: "password", password: "wrong" }, CTX),
      isCode("unauthorized"),
    );
  });

  it("raw key roundtrip is AAD-bound", () => {
    const key = new Uint8Array(32).fill(7);
    const env = sealSecret("k", { mode: "raw", key }, CTX);
    assert.equal(env.kdf, "raw");
    assert.equal(openSecret(env, { mode: "raw", key }, CTX), "k");
    assert.throws(() => openSecret(env, { mode: "raw", key }, { ...CTX, walletId: "x" }), isCode("unauthorized"));
    assert.throws(() => openSecret(env, { mode: "password", password: "p" }, CTX), isCode("invalid_argument"));
  });

  it("mode none stores plaintext hex", () => {
    const env = sealSecret('{"a":1}', { mode: "none" }, CTX);
    assert.equal(env.kdf, "none");
    assert.equal(openSecret(env, { mode: "none" }, CTX), '{"a":1}');
  });

  it("keyring derives once per salt and is interoperable with password mode", () => {
    const keyring = new PasswordKeyring("pin-1234", { N: 2 ** 14, r: 8, p: 1 });
    assert.equal(openSecret(V2_VECTOR, { mode: "keyring", keyring }, CTX), MNEMONIC_JSON);
    const a = sealSecret("a", { mode: "keyring", keyring }, CTX);
    const b = sealSecret("b", { mode: "keyring", keyring }, CTX);
    assert.equal(a.salt, b.salt);
    assert.notEqual(a.nonce, b.nonce);
    assert.equal(openSecret(b, { mode: "password", password: "pin-1234" }, CTX), "b");
    keyring.clear();
    assert.throws(() => sealSecret("c", { mode: "keyring", keyring }, CTX), isCode("unauthorized"));
  });

  it("rejects malformed hex", () => {
    assert.throws(() => fromHex("zz"), isCode("invalid_argument"));
    assert.throws(() => fromHex("abc"), isCode("invalid_argument"));
    assert.throws(
      () => openSecret({ ...V2_VECTOR, nonce: NONCE.slice(0, -2) + "g0" }, { mode: "password", password: "pin-1234" }, CTX),
      isCode("invalid_argument"),
    );
  });

  it("constant-time string compare", () => {
    assert.equal(timingSafeEqualStrings("pin", "pin"), true);
    assert.equal(timingSafeEqualStrings("pin", "pin2"), false);
  });
});
