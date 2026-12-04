import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { GrayError, type ChainFamily, type GrayChainId } from "@gray3/core";
import type { WalletAccount } from "../types.js";
import { concatBytes, fromBase64 } from "../util.js";
import type { PreparedTx } from "./types.js";
import { ByteReader } from "./decode.js";
import { readSuiTransactionData, verifySuiPrepared } from "./verify-sui.js";
import { verifyHederaPrepared } from "./verify-hedera.js";
import { verifyAlgorandPrepared } from "./verify-algorand.js";
import { kaspaScriptPublicKey, verifyKaspaPrepared } from "./verify-kaspa.js";

function account(chainId: GrayChainId, family: ChainFamily, address: string): WalletAccount {
  return { id: `row:${chainId}`, chainId, address, index: 0, path: "", family };
}

function prepared(
  chainId: GrayChainId,
  from: string,
  to: string,
  value: string,
  kind: PreparedTx["kind"] = "transfer",
): PreparedTx {
  return { chainId, from, to, value, kind, unsignedPayload: { family: "move", unsigned: {} } };
}

function rejects(fn: () => void, pattern: RegExp): void {
  assert.throws(fn, (e: unknown) => e instanceof GrayError && e.code === "invalid_argument" && pattern.test(e.message));
}

// ─── Sui ─────────────────────────────────────────────────────────────────────

const uleb = (n: number) => {
  const out: number[] = [];
  do {
    out.push((n & 0x7f) | (n >= 0x80 ? 0x80 : 0));
    n >>>= 7;
  } while (n);
  return Uint8Array.from(out);
};
const u16 = (n: number) => Uint8Array.of(n & 0xff, n >> 8);
const u64 = (n: bigint) => Uint8Array.from({ length: 8 }, (_, i) => Number((n >> BigInt(8 * i)) & 0xffn));
const addr = (byte: number) => new Uint8Array(32).fill(byte);
const pure = (b: Uint8Array) => concatBytes(uleb(0), uleb(b.length), b);
const ownedObject = (byte: number) => concatBytes(uleb(1), uleb(0), addr(byte), u64(1n), uleb(32), addr(byte));
const gas = uleb(0);
const input = (i: number) => concatBytes(uleb(1), u16(i));
const nested = (i: number, j: number) => concatBytes(uleb(3), u16(i), u16(j));
const vec = (items: Uint8Array[]) => concatBytes(uleb(items.length), ...items);
const split = (coin: Uint8Array, amounts: Uint8Array[]) => concatBytes(uleb(2), coin, vec(amounts));
const merge = (target: Uint8Array, sources: Uint8Array[]) => concatBytes(uleb(3), target, vec(sources));
const transfer = (objects: Uint8Array[], to: Uint8Array) => concatBytes(uleb(1), vec(objects), to);
const moveCall = concatBytes(uleb(0), addr(2), uleb(4), new TextEncoder().encode("coin"), uleb(4), new TextEncoder().encode("join"), vec([]), vec([]));

const SENDER = addr(0x11);
const SUI_SENDER = `0x${"11".repeat(32)}`;
const SUI_TO = `0x${"ab".repeat(32)}`;

function suiTx(inputs: Uint8Array[], commands: Uint8Array[], budget = 10_000_000n): Uint8Array {
  return concatBytes(
    uleb(0),
    uleb(0),
    vec(inputs),
    vec(commands),
    SENDER,
    vec([concatBytes(addr(0x33), u64(7n), uleb(32), addr(0x44))]),
    SENDER,
    u64(1000n),
    u64(budget),
    uleb(0),
  );
}

/** What `unsafe_paySui` builds: merge extra coins into gas, split, transfer. */
const PAY_SUI = suiTx(
  [ownedObject(0x55), pure(u64(12345n)), pure(addr(0xab))],
  [merge(gas, [input(0)]), split(gas, [input(1)]), transfer([nested(1, 0)], input(2))],
);

describe("Sui payload verification", () => {
  const acct = account("sui", "sui", SUI_SENDER);
  const ok = (txBytes: Uint8Array, p = prepared("sui", SUI_SENDER, SUI_TO, "12345")) =>
    verifySuiPrepared({ account: acct, prepared: p, txBytes, unsigned: { gasBudget: "10000000" } });

  it("accepts an unsafe_paySui transfer", () => ok(PAY_SUI));

  it("accepts a token transfer that splits a token coin, not gas", () => {
    const tx = suiTx(
      [ownedObject(0x55), ownedObject(0x56), pure(u64(500n)), pure(addr(0xab))],
      [merge(input(0), [input(1)]), split(input(0), [input(2)]), transfer([nested(1, 0)], input(3))],
    );
    ok(tx, prepared("sui", SUI_SENDER, SUI_TO, "500", "token_transfer"));
    rejects(() => ok(PAY_SUI, prepared("sui", SUI_SENDER, SUI_TO, "12345", "token_transfer")), /spends the gas coin/);
  });

  it("rejects a different recipient or amount", () => {
    rejects(() => ok(PAY_SUI, prepared("sui", SUI_SENDER, `0x${"cd".repeat(32)}`, "12345")), /recipient/);
    rejects(() => ok(PAY_SUI, prepared("sui", SUI_SENDER, SUI_TO, "12346")), /amount/);
  });

  it("rejects move calls, whole-coin transfers and a foreign sender", () => {
    rejects(() => ok(suiTx([pure(addr(0xab))], [moveCall])), /calls 0x/);
    rejects(() => ok(suiTx([pure(addr(0xab))], [transfer([gas], input(0))])), /not a split coin/);
    const other = account("sui", "sui", `0x${"22".repeat(32)}`);
    rejects(
      () => verifySuiPrepared({ account: other, prepared: prepared("sui", SUI_SENDER, SUI_TO, "12345"), txBytes: PAY_SUI, unsigned: {} }),
      /sender/,
    );
  });

  it("rejects a gas budget above the prepared budget", () => {
    const tx = suiTx(
      [pure(u64(12345n)), pure(addr(0xab))],
      [split(gas, [input(0)]), transfer([nested(0, 0)], input(1))],
      20_000_000n,
    );
    rejects(() => ok(tx), /gas budget/);
  });

  it("decodes a real mainnet TransactionData (ValidDuring expiration, address-balance gas)", () => {
    const raw = fromBase64(
      "AQAAAAAACQEBZH9nHL4FDn4RFBTN4WhhmggR6KKRcPILkYlCe3/FFn9KwIw6AAAAAAEBAU1SrDSYikQrbhSzZvjUhj/7pAAA1HroPizspW2Vf2UIu4SkNwAAAAAAAQEVPLAsmcNTOESk6L1KcqglIBS3DipUF88vhcGjzEI+MkrAjDoAAAAAAAEBWcHCvy7RWLFOKD1NSAGmimA4OH6PED0rInmlXx1TuNNorFQ6AAAAAAEBAdOcrBaOuDcqqOhMlK90HsT1F7Po39NXy05XbtMb76igSsCMOgAAAAABAAiR4TlOoQEAAAAIkeE5TqEBAAAAAQMBAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGAQAAAAAAAAAAAQD7qostYxzH1YL9tNtAdwxgpIJNsxNs4qTQjoSQquxA2QJhNgJjcQIHtbU3zf5NKthMVZVdf0spoXNVUtf3ZEb9OjHYi/X+AZoEcGVycANYUlAAB9ujRnLjDLBlsfk+OrVTGHaP1v72bBWULJ98uEbi+QDnBHVzZGMEVVNEQwAJAQAAAQEAAQIAAQMAAQQAAQUAAQYAAQcAAQgA4JCUcBdppS6yNFUofeRcpSjdW3yOLANtPhoB29WbchsA4JCUcBdppS6yNFUofeRcpSjdW3yOLANtPhoB29WbchtkAAAAAAAAAIDDyQEAAAAAAgEEBQAAAAAAAAEFBQAAAAAAAAAAIDWDSorBfKSPsUrI+ZwXyYdH6V3QcpSuQaRrOCJGpEmb476EDgFhAF9f9v4m1XZkfgjQdcpS+YDNV58zMTvj5UhOBqLCXPEXz38TLNh9XQcVes6WQ0JusPVIaMQtJ4kC2YihOKse1gFZItejq2vn16DPz428CPE+WBLVpvLvqFtioyr5A6lIVA==",
    );
    // SenderSignedData: vec len, 3-byte intent, TransactionData, signatures.
    const r = new ByteReader(raw, "SenderSignedData");
    assert.equal(r.uleb(), 1);
    r.bytes(3);
    const tx = readSuiTransactionData(r);
    assert.equal(tx.sender, "0xe09094701769a52eb23455287de45ca528dd5b7c8e2c036d3e1a01dbd59b721b");
    assert.equal(tx.gasOwner, tx.sender);
    assert.equal(tx.gasBudget, 30_000_000n);
    assert.equal(tx.gasPrice, 100n);
    assert.equal(tx.inputs.length, 9);
    assert.deepEqual(tx.commands.map((c) => c.kind), ["move_call"]);
    const sigs = r.uleb();
    for (let i = 0; i < sigs; i++) r.bytes(r.uleb());
    assert.equal(r.remaining, 0);
  });
});

// ─── Hedera ──────────────────────────────────────────────────────────────────

/** @hashgraph/sdk TransferTransaction: alias sender (payer 0.0.4242) → 0.0.98765, 12345 tinybars, 2 nodes. */
const HEDERA_TX =
  "Cm4qbApoChkKDAimltLWBhCT6OSFAhIHCAAQABiSIRgAEgYIABAAGAMYgMLXLyICCHgyAHI4CjYKIgoaCAAQACIUSmIxZiOtRX8CzcXZl97Wejg+xWkQ8cABGAAKEAoICAAQABjNgwYQ8sABGAASAApuKmwKaAoZCgwIppbS1gYQk+jkhQISBwgAEAAYkiEYABIGCAAQABgEGIDC1y8iAgh4MgByOAo2CiIKGggAEAAiFEpiMWYjrUV/As3F2Zfe1no4PsVpEPHAARgAChAKCAgAEAAYzYMGEPLAARgAEgA=";
const HEDERA_FROM = "0x4a62316623ad457f02cdc5d997ded67a383ec569";

describe("Hedera payload verification", () => {
  const acct = account("hedera", "hedera", HEDERA_FROM);
  const run = (to: string, value: string, from = HEDERA_FROM, payerAccountId = "0.0.4242") =>
    verifyHederaPrepared({
      account: acct,
      prepared: prepared("hedera", from, to, value),
      txBytes: fromBase64(HEDERA_TX),
      unsigned: { payerAccountId },
    });

  it("accepts the SDK-built transfer on every node body", () => run("0.0.98765", "12345"));

  it("rejects a different recipient, amount or sender", () => {
    rejects(() => run("0.0.98766", "12345"), /another account/);
    rejects(() => run("0.0.98765", "1"), /amount/);
    rejects(() => run("0.0.98765", "12345", "0x0000000000000000000000000000000000000001"), /sender/);
    rejects(() => run("0.0.98765", "12345", HEDERA_FROM, "0.0.1"), /payer/);
  });
});

// ─── Algorand ────────────────────────────────────────────────────────────────

const ALGO_FROM = "LNTRO6DTZGSP6ADPIQ6HG3ABGHYUGKZDRJHXKAIFVMJCE6EWNZUHQIKJNE";
const ALGO_TO = "YUONTERURZKE3UFSHQ4FU7ADTBUIEP5X53E5EWUSRKSDBM2VVBNQZTDRDI";
/** algosdk 3 encodeUnsignedTransaction output. */
const ALGO = {
  pay: "iqNhbXTNMDmjZmVlzQPoomZ2ZKNnZW6sbWFpbm5ldC12MS4womdoxCDAYcTY/B293tLXYEvkVo4/bQQZh6w3veS2ILWrOSSK36Jsds0ETKRub3RlxAJoaaNyY3bEIMUc2ZI0jlRN0LI8OFp8A5hogj+37snSWpKKpDCzVahbo3NuZMQgW2cXeHPJpP8Ab0Q8c2wBMfFDKyOKT3UBBasSIniWbmikdHlwZaNwYXk=",
  close: "iqNhbXTNMDmlY2xvc2XEIMUc2ZI0jlRN0LI8OFp8A5hogj+37snSWpKKpDCzVahbo2ZlZc0D6KJmdmSjZ2VurG1haW5uZXQtdjEuMKJnaMQgwGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit+ibHbNBEyjcmN2xCDFHNmSNI5UTdCyPDhafAOYaII/t+7J0lqSiqQws1WoW6NzbmTEIFtnF3hzyaT/AG9EPHNsATHxQysjik91AQWrEiJ4lm5opHR5cGWjcGF5",
  rekey: "iqNhbXTNMDmjZmVlzQPoomZ2ZKNnZW6sbWFpbm5ldC12MS4womdoxCDAYcTY/B293tLXYEvkVo4/bQQZh6w3veS2ILWrOSSK36Jsds0ETKNyY3bEIMUc2ZI0jlRN0LI8OFp8A5hogj+37snSWpKKpDCzVahbpXJla2V5xCDFHNmSNI5UTdCyPDhafAOYaII/t+7J0lqSiqQws1WoW6NzbmTEIFtnF3hzyaT/AG9EPHNsATHxQysjik91AQWrEiJ4lm5opHR5cGWjcGF5",
  axfer: "iqRhYW10zQMJpGFyY3bEIMUc2ZI0jlRN0LI8OFp8A5hogj+37snSWpKKpDCzVahbo2ZlZc0D6KJmdmSjZ2VurG1haW5uZXQtdjEuMKJnaMQgwGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit+ibHbNBEyjc25kxCBbZxd4c8mk/wBvRDxzbAEx8UMrI4pPdQEFqxIieJZuaKR0eXBlpWF4ZmVypHhhaWTOAeGrcA==",
};

describe("Algorand payload verification", () => {
  const acct = account("algorand", "algorand", ALGO_FROM);
  const run = (b64: string, p: PreparedTx, unsigned: Record<string, unknown> = { fee: "1000" }) =>
    verifyAlgorandPrepared({ account: acct, prepared: p, txnBytes: fromBase64(b64), unsigned });

  it("accepts a payment and an asset transfer", () => {
    run(ALGO.pay, prepared("algorand", ALGO_FROM, ALGO_TO, "12345"));
    run(ALGO.axfer, prepared("algorand", ALGO_FROM, ALGO_TO, "777", "token_transfer"), { fee: "1000", token: "31566704" });
  });

  it("rejects close-out and rekey", () => {
    rejects(() => run(ALGO.close, prepared("algorand", ALGO_FROM, ALGO_TO, "12345")), /unexpected field close/);
    rejects(() => run(ALGO.rekey, prepared("algorand", ALGO_FROM, ALGO_TO, "12345")), /unexpected field rekey/);
  });

  it("rejects a different recipient, amount, asset, sender or a higher fee", () => {
    rejects(() => run(ALGO.pay, prepared("algorand", ALGO_FROM, ALGO_FROM, "12345")), /recipient/);
    rejects(() => run(ALGO.pay, prepared("algorand", ALGO_FROM, ALGO_TO, "1")), /amount/);
    rejects(
      () => run(ALGO.axfer, prepared("algorand", ALGO_FROM, ALGO_TO, "777", "token_transfer"), { token: "1" }),
      /asset/,
    );
    rejects(
      () => verifyAlgorandPrepared({ account: account("algorand", "algorand", ALGO_TO), prepared: prepared("algorand", ALGO_TO, ALGO_TO, "12345"), txnBytes: fromBase64(ALGO.pay), unsigned: {} }),
      /sender/,
    );
    rejects(() => run(ALGO.pay, prepared("algorand", ALGO_FROM, ALGO_TO, "12345"), { fee: "999" }), /fee/);
  });
});

// ─── Kaspa ───────────────────────────────────────────────────────────────────

const KAS_FROM = "kaspa:qzvfczmkedtrju0aexl0x8kqds6kpueyn4hwnewc83tky4vkup0k76syn0nlc";
const KAS_TO = "kaspa:qpttx29npj9ltqu7yszcw3u8jsytmvmzg8wfctnuvx065y4jjgykwxwa0exz2";
const OWN_SPK = "000020989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6fac";
const TO_SPK = "00002056b328b30c8bf5839e24058747879408bdb36241dc9c2e7c619faa12b2920967ac";

/** kaspa-wasm createTransactions → serializeToSafeJSON (12,345,678 sompi, fee 82,050). */
function kaspaTx(outputs: Array<[string, string]>): string {
  return JSON.stringify({
    version: 0,
    inputs: [{ transactionId: "11".repeat(32), index: 0, utxo: { amount: "500000000", scriptPublicKey: OWN_SPK } }],
    outputs: outputs.map(([value, scriptPublicKey]) => ({ value, scriptPublicKey })),
    subnetworkId: "0".repeat(40),
    payload: "",
  });
}

describe("Kaspa payload verification", () => {
  const acct = account("kaspa", "kaspa", KAS_FROM);
  const run = (json: string, value = "12345678", to = KAS_TO) =>
    verifyKaspaPrepared({ account: acct, prepared: prepared("kaspa", KAS_FROM, to, value), unsignedTxJson: json, unsigned: { fee: "82050" } });

  it("derives script public keys from addresses", () => {
    assert.equal(kaspaScriptPublicKey(KAS_FROM), OWN_SPK);
    assert.equal(kaspaScriptPublicKey(KAS_TO), TO_SPK);
    rejects(() => kaspaScriptPublicKey(KAS_TO.slice(0, -1) + "q"), /checksum/);
  });

  it("accepts the wasm-built transfer with change back to the sender", () => {
    run(kaspaTx([["12345678", TO_SPK], ["487572272", OWN_SPK]]));
  });

  it("rejects a third-party output, a different amount or a higher fee", () => {
    const stranger = `000020${"77".repeat(32)}ac`;
    rejects(() => run(kaspaTx([["12345678", TO_SPK], ["487572272", stranger]])), /unexpected address/);
    rejects(() => run(kaspaTx([["12345678", TO_SPK], ["487572272", OWN_SPK]]), "1"), /amount/);
    rejects(() => run(kaspaTx([["12345678", TO_SPK], ["400000000", OWN_SPK]])), /fee/);
  });

  it("rejects inputs that are not the sender's UTXOs", () => {
    const json = kaspaTx([["12345678", TO_SPK]]).replace(OWN_SPK, TO_SPK);
    rejects(() => run(json), /UTXO/);
  });
});

