import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { pathSlotsForFamily } from "@gray3/core";
import { defaultPath, parseIndexFromPath, resolveHdPlacement } from "./derive.js";

describe("HD paths", () => {
  it("defaultPath matches pathSlots families", () => {
    assert.equal(defaultPath("ethereum", 0), "m/44'/60'/0'/0/0");
    assert.equal(pathSlotsForFamily("evm"), 3);

    assert.equal(defaultPath("solana", 2), "m/44'/501'/2'/0'");
    assert.equal(pathSlotsForFamily("solana"), 2);

    assert.equal(defaultPath("near", 1), "m/44'/397'/1'");
    assert.equal(pathSlotsForFamily("near"), 1);

    assert.equal(defaultPath("polkadot", 3), "//3");
    assert.equal(pathSlotsForFamily("polkadot"), 1);

    assert.equal(defaultPath("bitcoin", 0), "m/84'/0'/0'/0/0");
    assert.equal(defaultPath("sui", 0), "m/44'/784'/0'/0'/0'");
  });

  it("parseIndexFromPath reads last numeric segment", () => {
    assert.equal(parseIndexFromPath("m/44'/60'/0'/0/5"), 5);
    assert.equal(parseIndexFromPath("m/44'/501'/2'/0'"), 2);
    assert.equal(parseIndexFromPath("//7"), 7);
  });

  it("resolveHdPlacement prefers custom path", () => {
    const custom = resolveHdPlacement({
      chainId: "ethereum",
      index: 9,
      path: "m/44'/60'/0'/0/3",
    });
    assert.equal(custom.path, "m/44'/60'/0'/0/3");
    assert.equal(custom.index, 3);

    const byIndex = resolveHdPlacement({ chainId: "ethereum", index: 4 });
    assert.equal(byIndex.path, "m/44'/60'/0'/0/4");
    assert.equal(byIndex.index, 4);
  });
});
