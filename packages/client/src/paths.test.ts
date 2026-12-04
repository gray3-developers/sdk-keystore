import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { GrayError } from "@gray3/core";
import {
  assertValidFamilyPaths,
  bitcoinNativePath,
  bitcoinTypePaths,
  customPathForChain,
  defaultFamilyPaths,
  listDerivationPaths,
} from "./paths.js";

describe("bitcoin path keys", () => {
  it("accepts bitcoin_* type keys", () => {
    assert.doesNotThrow(() =>
      assertValidFamilyPaths({
        bitcoin: "m/84'/0'/0'/0/0",
        bitcoin_native: "m/84'/0'/0'/0/0",
        bitcoin_nested: "m/49'/0'/0'/0/0",
        bitcoin_legacy: "m/44'/0'/0'/0/0",
        bitcoin_taproot: "m/86'/0'/0'/0/0",
      }),
    );
  });

  it("rejects unknown keys", () => {
    assert.throws(
      () => assertValidFamilyPaths({ bitcoin_foo: "m/84'/0'/0'/0/0" } as never),
      GrayError,
    );
  });

  it("bitcoin_native wins over bitcoin for primary", () => {
    const paths = {
      bitcoin: "m/84'/0'/0'/0/0",
      bitcoin_native: "m/84'/0'/0'/0/5",
    };
    assert.equal(bitcoinNativePath(paths), "m/84'/0'/0'/0/5");
    assert.equal(customPathForChain(paths, "bitcoin"), "m/84'/0'/0'/0/5");
  });

  it("bitcoinTypePaths maps all slots", () => {
    assert.deepEqual(
      bitcoinTypePaths({
        bitcoin: "m/84'/0'/0'/0/0",
        bitcoin_nested: "m/49'/0'/0'/0/0",
        bitcoin_legacy: "m/44'/0'/0'/0/0",
        bitcoin_taproot: "m/86'/0'/0'/0/0",
      }),
      {
        native: "m/84'/0'/0'/0/0",
        nested: "m/49'/0'/0'/0/0",
        legacy: "m/44'/0'/0'/0/0",
        taproot: "m/86'/0'/0'/0/0",
      },
    );
  });
});

describe("listDerivationPaths", () => {
  it("includes evm once and all bitcoin slot keys", () => {
    const rows = listDerivationPaths({
      chains: ["ethereum", "base", "bitcoin", "solana"],
    });
    const keys = rows.map((r) => r.key);
    assert.equal(keys.filter((k) => k === "evm").length, 1);
    assert.ok(keys.includes("bitcoin"));
    assert.ok(keys.includes("bitcoin_native"));
    assert.ok(keys.includes("bitcoin_nested"));
    assert.ok(keys.includes("bitcoin_legacy"));
    assert.ok(keys.includes("bitcoin_taproot"));
    assert.ok(keys.includes("solana"));
    assert.ok(!keys.includes("ethereum"));
    assert.ok(!keys.includes("base"));

    const nested = rows.find((r) => r.key === "bitcoin_nested");
    assert.equal(nested?.path, "m/49'/0'/0'/0/0");
    assert.equal(nested?.addressType, "nested_segwit");
  });

  it("defaultFamilyPaths is paths-shaped", () => {
    const paths = defaultFamilyPaths({
      chains: ["bitcoin", "ethereum"],
    });
    assert.equal(paths.evm, "m/44'/60'/0'/0/0");
    assert.equal(paths.bitcoin, "m/84'/0'/0'/0/0");
    assert.equal(paths.bitcoin_taproot, "m/86'/0'/0'/0/0");
  });
});
