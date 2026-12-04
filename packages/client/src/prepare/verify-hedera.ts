import { bytesToHex } from "../util.js";
import type { WalletAccount } from "../types.js";
import type { PreparedTx } from "./types.js";
import { decodeProto, protoBytes, protoInt, type ProtoField } from "./decode.js";
import { reject, sameAddress, toBigIntStrict } from "./verify.js";

/**
 * HAPI messages read here (field numbers):
 *
 *   TransactionList   { repeated Transaction transaction_list = 1 }
 *   Transaction       { bytes signedTransactionBytes = 5 }
 *   SignedTransaction { bytes bodyBytes = 1; SignatureMap sigMap = 2 }
 *   TransactionBody   { transactionID = 1; nodeAccountID = 2; transactionFee = 3;
 *                       transactionValidDuration = 4; generateRecord = 5; memo = 6;
 *                       CryptoTransferTransactionBody cryptoTransfer = 14 }
 *   TransactionID     { transactionValidStart = 1; AccountID accountID = 2; … }
 *   AccountID         { shardNum = 1; realmNum = 2; accountNum = 3; bytes alias = 4 }
 *   CryptoTransfer    { TransferList transfers = 1; repeated TokenTransferList tokenTransfers = 2 }
 *   TransferList      { repeated AccountAmount accountAmounts = 1 }
 *   AccountAmount     { AccountID accountID = 1; sint64 amount = 2; bool is_approval = 3 }
 */

const BODY_FIELDS: ReadonlySet<number> = new Set([1, 2, 3, 4, 5, 6, 14]);

/** `0.0.N` for numeric ids, `0x…` for 20-byte EVM aliases. */
function accountId(bytes: Uint8Array | undefined, what: string): string {
  if (!bytes) reject(`Hedera ${what} is missing`);
  const f = decodeProto(bytes);
  const alias = protoBytes(f, 4);
  if (alias) {
    if (alias.length !== 20) reject(`Hedera ${what} uses an unsupported key alias`);
    return `0x${bytesToHex(alias)}`;
  }
  return `${protoInt(f, 1) ?? 0n}.${protoInt(f, 2) ?? 0n}.${protoInt(f, 3) ?? 0n}`;
}

function sameAccount(a: string, b: string): boolean {
  const norm = (x: string) => x.trim().toLowerCase().replace(/-[a-z]{5}$/, "");
  if (a.startsWith("0x") || b.startsWith("0x")) return sameAddress("evm", a, b);
  return norm(a) === norm(b);
}

function zigzag(n: bigint): bigint {
  return n & 1n ? -((n + 1n) >> 1n) : n >> 1n;
}

/** Every node body of the TransactionList (or the single Transaction). */
export function hederaBodies(bytes: Uint8Array): ProtoField[][] {
  const top = decodeProto(bytes);
  if (top.length === 0) reject("Hedera payload is empty");
  const txs = top.every((f) => f.field === 1 && f.wire === 2) ? top.map((f) => f.bytes!) : [bytes];
  return txs.map((tx) => {
    const fields = decodeProto(tx);
    const signed = protoBytes(fields, 5);
    if (!signed || fields.length !== 1) reject("Hedera transaction is not signedTransactionBytes");
    const body = decodeProto(signed).filter((f) => f.field === 1);
    if (body.length !== 1 || !body[0]!.bytes) reject("Hedera transaction must have one body");
    return decodeProto(body[0]!.bytes);
  });
}

/**
 * Hedera HBAR transfer: every node body is a plain CryptoTransfer that moves exactly `value`
 * tinybars from the sender to the summary recipient (no token transfers, no allowance spends,
 * no other accounts). The payer is the sender, or — for an EVM-alias sender, which cannot pay
 * — the numeric `payerAccountId` the cloud resolved; it only covers the network fee.
 */
export function verifyHederaPrepared(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  txBytes: Uint8Array;
  unsigned?: Record<string, unknown>;
}): void {
  const { account, prepared } = input;
  const payerId = input.unsigned?.payerAccountId;
  const allowedPayer =
    prepared.from.startsWith("0x") && typeof payerId === "string" && /^\d+\.\d+\.\d+$/.test(payerId)
      ? payerId
      : prepared.from;
  if (prepared.kind !== "transfer") reject(`Hedera ${prepared.kind} payloads cannot be verified`);
  if (prepared.from.startsWith("0x") && !sameAddress("evm", prepared.from, account.address)) {
    reject("sender (from) is not this account");
  }
  const value = toBigIntStrict(prepared.value, "prepared value");

  for (const body of hederaBodies(input.txBytes)) {
    for (const f of body) {
      if (!BODY_FIELDS.has(f.field)) reject(`Hedera transaction has unexpected body field ${f.field}`);
    }
    const crypto = protoBytes(body, 14);
    if (!crypto) reject("Hedera transaction is not a CryptoTransfer");

    const txId = protoBytes(body, 1);
    const payer = accountId(txId ? protoBytes(decodeProto(txId), 2) : undefined, "payer");
    if (!sameAccount(payer, allowedPayer)) reject("Hedera payer is not the sender");

    const cf = decodeProto(crypto);
    if (cf.some((f) => f.field !== 1)) reject("Hedera transfer moves tokens");
    const list = protoBytes(cf, 1);
    const amounts = list ? decodeProto(list) : [];
    let debit = 0n;
    let credit = 0n;
    for (const aa of amounts) {
      if (aa.field !== 1 || !aa.bytes) reject("Hedera transfer list is malformed");
      const f = decodeProto(aa.bytes);
      if (protoInt(f, 3)) reject("Hedera transfer spends an allowance");
      const who = accountId(protoBytes(f, 1), "transfer account");
      const amount = zigzag(protoInt(f, 2) ?? 0n);
      if (amount < 0n && sameAccount(who, prepared.from)) debit -= amount;
      else if (amount > 0n && sameAccount(who, prepared.to)) credit += amount;
      else if (amount !== 0n) reject("Hedera transfer moves funds for another account");
    }
    if (debit !== value || credit !== value) reject("Hedera amount differs from summary");
  }
}
