import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { pathSlotsForFamily, type ChainFamily } from "./types.js";
import { listChains } from "./resolve.js";
import { toPublicChainSummary } from "./support-codes.js";

describe("pathSlots", () => {
  it("maps families to 1 | 2 | 3", () => {
    assert.equal(pathSlotsForFamily("evm"), 3);
    assert.equal(pathSlotsForFamily("solana"), 2);
    assert.equal(pathSlotsForFamily("near"), 1);
    assert.equal(pathSlotsForFamily("polkadot"), 1);
    assert.equal(pathSlotsForFamily("sui"), 3);
  });

  it("every catalog chain has pathSlots on public summary", () => {
    for (const chain of listChains()) {
      const row = toPublicChainSummary(chain);
      assert.ok(
        row.pathSlots === 1 || row.pathSlots === 2 || row.pathSlots === 3,
        `${chain.id} missing pathSlots`,
      );
      assert.equal(row.pathSlots, pathSlotsForFamily(chain.family as ChainFamily));
    }
  });
});
