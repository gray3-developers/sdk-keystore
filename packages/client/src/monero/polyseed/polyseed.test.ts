/**
 * Polyseed tests - verifies against Feather/Cake test vector.
 *
 * Test vector source: polyseed_dart example
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  detectMoneroSeedType,
  isPolyseedMnemonic,
  createPolyseed,
  decodePolyseed,
  POLYSEED_NUM_WORDS,
  LEGACY_MONERO_NUM_WORDS,
} from "./index.js";

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

describe("polyseed", () => {
  // Official test vector from polyseed_dart / Feather / Cake
  const TEST_VECTOR = {
    mnemonic:
      "unaware yard donate shallow slot sing oil oxygen loyal bench near hill surround forum execute lamp",
    birthdayUnix: 1693622412,
    keyHex: "cbbd142d38347773d44aa830f5f01442aa6d0d3bb48571884479531248e6fa1c",
  };

  describe("detectMoneroSeedType", () => {
    it("should detect 16-word polyseed", () => {
      assert.equal(detectMoneroSeedType(TEST_VECTOR.mnemonic), "polyseed");
    });

    it("should detect 25-word legacy seed", () => {
      const legacy25 = Array(LEGACY_MONERO_NUM_WORDS).fill("word").join(" ");
      assert.equal(detectMoneroSeedType(legacy25), "legacy");
    });

    it("should return undefined for other word counts", () => {
      assert.equal(detectMoneroSeedType("one two three"), undefined);
      assert.equal(detectMoneroSeedType(Array(12).fill("word").join(" ")), undefined);
      assert.equal(detectMoneroSeedType(Array(24).fill("word").join(" ")), undefined);
    });

    it("should handle extra whitespace", () => {
      const padded = "  " + TEST_VECTOR.mnemonic.replace(/ /g, "   ") + "  ";
      assert.equal(detectMoneroSeedType(padded), "polyseed");
    });
  });

  describe("isPolyseedMnemonic", () => {
    it("should return true for 16-word mnemonic", () => {
      assert.equal(isPolyseedMnemonic(TEST_VECTOR.mnemonic), true);
    });

    it("should return false for non-16-word mnemonic", () => {
      assert.equal(isPolyseedMnemonic("one two three"), false);
      assert.equal(isPolyseedMnemonic(Array(25).fill("word").join(" ")), false);
    });
  });

  describe("decodePolyseed", () => {
    it("should decode test vector correctly", () => {
      const result = decodePolyseed(TEST_VECTOR.mnemonic);

      assert.equal(result.mnemonic, TEST_VECTOR.mnemonic.toLowerCase());
      assert.equal(result.birthdayUnix, TEST_VECTOR.birthdayUnix);
      assert.equal(bytesToHex(result.spendSecretKey), TEST_VECTOR.keyHex);
    });

    it("should normalize mnemonic case", () => {
      const upperMnemonic = TEST_VECTOR.mnemonic.toUpperCase();
      const result = decodePolyseed(upperMnemonic);
      assert.equal(result.mnemonic, TEST_VECTOR.mnemonic.toLowerCase());
    });

    it("should throw on invalid word count", () => {
      assert.throws(
        () => decodePolyseed("one two three"),
        (err: Error) => err.message.includes("16 words"),
      );
    });

    it("should throw on unknown words", () => {
      const badMnemonic = TEST_VECTOR.mnemonic.replace("unaware", "xyzabc");
      assert.throws(
        () => decodePolyseed(badMnemonic),
        (err: Error) => err.message.includes("Unknown word"),
      );
    });

    it("should throw on invalid checksum", () => {
      // Swap two words to break checksum
      const words = TEST_VECTOR.mnemonic.split(" ");
      const w0 = words[0] ?? "";
      const w1 = words[1] ?? "";
      [words[0], words[1]] = [w1, w0];
      const badMnemonic = words.join(" ");
      assert.throws(
        () => decodePolyseed(badMnemonic),
        (err: Error) => err.message.includes("checksum"),
      );
    });
  });

  describe("createPolyseed", () => {
    it("should create valid polyseed", () => {
      const result = createPolyseed();

      assert.equal(typeof result.mnemonic, "string");
      assert.equal(result.mnemonic.split(" ").length, POLYSEED_NUM_WORDS);
      assert.equal(typeof result.birthdayUnix, "number");
      assert.ok(result.birthdayUnix > 0);
      assert.ok(result.spendSecretKey instanceof Uint8Array);
      assert.equal(result.spendSecretKey.length, 32);
    });

    it("should respect custom birthday", () => {
      const customBirthday = 1700000000; // Nov 2023
      const result = createPolyseed({ birthdayUnix: customBirthday });

      // Birthday is quantized to ~monthly intervals, so check it's close
      const diff = Math.abs(result.birthdayUnix - customBirthday);
      assert.ok(diff < 3_000_000, `Birthday diff ${diff} is too large`);
    });

    it("should create unique seeds", () => {
      const seeds = new Set<string>();
      for (let i = 0; i < 10; i++) {
        const result = createPolyseed();
        seeds.add(result.mnemonic);
      }
      assert.equal(seeds.size, 10, "All seeds should be unique");
    });
  });

  describe("roundtrip", () => {
    it("should decode created polyseed correctly", () => {
      const created = createPolyseed();
      const decoded = decodePolyseed(created.mnemonic);

      assert.equal(decoded.mnemonic, created.mnemonic.toLowerCase());
      assert.equal(decoded.birthdayUnix, created.birthdayUnix);
      assert.equal(
        bytesToHex(decoded.spendSecretKey),
        bytesToHex(created.spendSecretKey),
      );
    });

    it("should roundtrip multiple times consistently", () => {
      for (let i = 0; i < 5; i++) {
        const created = createPolyseed();
        const decoded = decodePolyseed(created.mnemonic);

        assert.equal(decoded.mnemonic, created.mnemonic.toLowerCase());
        assert.equal(
          bytesToHex(decoded.spendSecretKey),
          bytesToHex(created.spendSecretKey),
        );
      }
    });
  });
});
