import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { GrayError, httpStatusForGrayError } from "./gray-error.js";

describe("GrayError status map", () => {
  it("maps platform codes to HTTP status", () => {
    const cases: Array<[string, number]> = [
      ["plan_feature_denied", 403],
      ["credits_exhausted", 402],
      ["card_required", 402],
      ["needs_wallet_sync", 409],
      ["not_implemented", 501],
      ["invalid_argument", 400],
      ["unauthorized", 401],
    ];
    for (const [code, status] of cases) {
      assert.equal(new GrayError({ code, message: code }).httpStatus, status, code);
      assert.equal(httpStatusForGrayError({ code }), status, code);
    }
  });
});
