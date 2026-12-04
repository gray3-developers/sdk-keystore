import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { isGrayError } from "../errors/gray-error.js";
import { assertCustomChain, redactUrl } from "./custom.js";
import { requireChain } from "./resolve.js";

const base = {
  id: "my-fork",
  name: "My Fork",
  family: "evm",
  native: { symbol: "ETH", name: "Ether", decimals: 18 },
  explorer: { url: "https://explorer.example" },
  rpcUrl: "https://rpc.example/v1/SECRET_KEY?apikey=abc",
  evmChainId: 99999,
};

describe("custom chains", () => {
  it("accepts https rpc + explorer", () => {
    const c = assertCustomChain(base);
    assert.equal(c.rpcUrl, base.rpcUrl);
  });

  it("accepts http only for loopback rpc", () => {
    for (const rpcUrl of [
      "http://localhost:8545",
      "http://127.0.0.1:8545",
      "http://[::1]:8545",
    ]) {
      assert.equal(assertCustomChain({ ...base, rpcUrl }).rpcUrl, rpcUrl);
    }
  });

  it("rejects plain http rpc and redacts path/query in the error", () => {
    assert.throws(
      () =>
        assertCustomChain({
          ...base,
          rpcUrl: "http://rpc.example/v1/SECRET_KEY?apikey=abc",
        }),
      (e: unknown) =>
        isGrayError(e) &&
        e.code === "invalid_argument" &&
        !e.message.includes("SECRET_KEY") &&
        !e.message.includes("apikey"),
    );
  });

  it("rejects non-https explorer (even loopback)", () => {
    for (const url of ["http://explorer.example", "http://localhost:4000", "javascript:alert(1)"]) {
      assert.throws(
        () => assertCustomChain({ ...base, explorer: { url } }),
        (e: unknown) => isGrayError(e) && e.code === "invalid_argument",
      );
    }
  });

  it("redactUrl keeps origin only", () => {
    assert.equal(redactUrl("https://a.b/c?d=1"), "https://a.b/…");
    assert.equal(redactUrl("https://a.b"), "https://a.b");
    assert.equal(redactUrl("not a url"), "<invalid url>");
  });
});

describe("catalog lookups", () => {
  it("requireChain throws GrayError for unknown ids", () => {
    assert.throws(
      () => requireChain("nope"),
      (e: unknown) => isGrayError(e) && e.code === "invalid_argument",
    );
  });
});
