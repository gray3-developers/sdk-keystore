import { bytesToHex } from "../util.js";
import type { WalletAccount } from "../types.js";
import type { PreparedTx } from "./types.js";
import { ByteReader, malformed, readTypeTag } from "./decode.js";
import { reject, sameAddress, toBigIntStrict } from "./verify.js";

/**
 * Sui `TransactionData` (BCS, V1) as built by `unsafe_paySui` / `unsafe_pay`:
 *
 *   TransactionData::V1 { kind, sender, gas_data, expiration }
 *   TransactionKind::ProgrammableTransaction { inputs: Vec<CallArg>, commands: Vec<Command> }
 *   GasData { payment: Vec<ObjectRef>, owner, price: u64, budget: u64 }
 */

export type SuiArgument =
  | { kind: "gas" }
  | { kind: "input"; index: number }
  | { kind: "result"; index: number }
  | { kind: "nested"; index: number; sub: number };

export type SuiCallArg =
  | { kind: "pure"; bytes: Uint8Array }
  | { kind: "object" };

export type SuiCommand =
  | { kind: "move_call"; target: string }
  | { kind: "transfer_objects"; objects: SuiArgument[]; address: SuiArgument }
  | { kind: "split_coins"; coin: SuiArgument; amounts: SuiArgument[] }
  | { kind: "merge_coins"; target: SuiArgument; sources: SuiArgument[] }
  | { kind: "other"; variant: number };

export type SuiTransactionData = {
  sender: string;
  inputs: SuiCallArg[];
  commands: SuiCommand[];
  gasOwner: string;
  gasPrice: bigint;
  gasBudget: bigint;
};

const LABEL = "Sui TransactionData";

function address(r: ByteReader): string {
  return `0x${bytesToHex(r.bytes(32))}`;
}

function objectRef(r: ByteReader): void {
  r.bytes(32);
  r.uintLE(8);
  r.bytes(r.uleb());
}

function argument(r: ByteReader): SuiArgument {
  const v = r.uleb();
  if (v === 0) return { kind: "gas" };
  if (v === 1) return { kind: "input", index: Number(r.uintLE(2)) };
  if (v === 2) return { kind: "result", index: Number(r.uintLE(2)) };
  if (v === 3) return { kind: "nested", index: Number(r.uintLE(2)), sub: Number(r.uintLE(2)) };
  return malformed(`${LABEL} argument`);
}

function vec<T>(r: ByteReader, item: (r: ByteReader) => T): T[] {
  const n = r.uleb();
  const out: T[] = [];
  for (let i = 0; i < n; i++) out.push(item(r));
  return out;
}

function callArg(r: ByteReader): SuiCallArg {
  const v = r.uleb();
  if (v === 0) return { kind: "pure", bytes: r.bytes(r.uleb()) };
  if (v === 2) reject("Sui transaction withdraws from an address balance");
  if (v !== 1) return malformed(`${LABEL} input kind ${v}`);
  const o = r.uleb();
  if (o === 0 || o === 2) {
    objectRef(r); // ImmOrOwnedObject / Receiving
  } else if (o === 1) {
    r.bytes(32); // SharedObject { id, initial_shared_version, mutable }
    r.uintLE(8);
    r.u8();
  } else {
    malformed(`${LABEL} object arg`);
  }
  return { kind: "object" };
}

function command(r: ByteReader): SuiCommand {
  const v = r.uleb();
  switch (v) {
    case 0: {
      const pkg = address(r);
      const target = `${pkg}::${r.bcsString()}::${r.bcsString()}`;
      vec(r, (x) => readTypeTag(x));
      vec(r, argument);
      return { kind: "move_call", target };
    }
    case 1: {
      const objects = vec(r, argument);
      return { kind: "transfer_objects", objects, address: argument(r) };
    }
    case 2: {
      const coin = argument(r);
      return { kind: "split_coins", coin, amounts: vec(r, argument) };
    }
    case 3: {
      const target = argument(r);
      return { kind: "merge_coins", target, sources: vec(r, argument) };
    }
    default:
      // Publish / MakeMoveVec / Upgrade: never part of a payment.
      return { kind: "other", variant: v };
  }
}

function optionU64(r: ByteReader): void {
  const tag = r.u8();
  if (tag === 1) r.uintLE(8);
  else if (tag !== 0) malformed(`${LABEL} option`);
}

/** None | Epoch(u64) | ValidDuring { min/max epoch, min/max timestamp, chain, nonce }. */
function expiration(r: ByteReader): void {
  const v = r.uleb();
  if (v === 0) return;
  if (v === 1) {
    r.uintLE(8);
    return;
  }
  if (v !== 2) malformed(`${LABEL} expiration`);
  for (let i = 0; i < 4; i++) optionU64(r);
  r.bytes(r.uleb());
  r.u32();
}

/** Read one `TransactionData` (no trailing-bytes check, so it can sit inside `SenderSignedData`). */
export function readSuiTransactionData(r: ByteReader): SuiTransactionData {
  if (r.uleb() !== 0) malformed(`${LABEL} version`);
  if (r.uleb() !== 0) reject("Sui transaction is not a programmable transaction");
  const inputs = vec(r, callArg);
  const commands: SuiCommand[] = [];
  const n = r.uleb();
  for (let i = 0; i < n; i++) {
    const c = command(r);
    commands.push(c);
    if (c.kind === "other") return { sender: "", inputs, commands, gasOwner: "", gasPrice: 0n, gasBudget: 0n };
  }
  const sender = address(r);
  vec(r, objectRef);
  const gasOwner = address(r);
  const gasPrice = r.uintLE(8);
  const gasBudget = r.uintLE(8);
  expiration(r);
  return { sender, inputs, commands, gasOwner, gasPrice, gasBudget };
}

export function decodeSuiTransactionData(bytes: Uint8Array): SuiTransactionData {
  const r = new ByteReader(bytes, LABEL);
  const tx = readSuiTransactionData(r);
  if (tx.commands.every((c) => c.kind !== "other")) r.end();
  return tx;
}

function pureInput(tx: SuiTransactionData, arg: SuiArgument, what: string): Uint8Array {
  if (arg.kind !== "input") reject(`Sui ${what} is not a transaction input`);
  const input = tx.inputs[arg.index];
  if (!input || input.kind !== "pure") reject(`Sui ${what} is not a pure input`);
  return input.bytes;
}

function u64(bytes: Uint8Array): bigint {
  if (bytes.length !== 8) reject("Sui split amount is not a u64");
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

/**
 * Sui payment: only SplitCoins / MergeCoins / TransferObjects; every transferred object is a
 * freshly split coin sent to the summary recipient, and the split amounts add up to the
 * summary value. Native transfers split the gas coin; token transfers must not touch it.
 * The coin type of token inputs is not in the payload (object ids only).
 */
export function verifySuiPrepared(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  txBytes: Uint8Array;
  unsigned: Record<string, unknown>;
}): void {
  const { account, prepared, unsigned } = input;
  if (prepared.kind !== "transfer" && prepared.kind !== "token_transfer") {
    reject(`Sui ${prepared.kind} payloads cannot be verified`);
  }
  const tx = decodeSuiTransactionData(input.txBytes);
  for (const c of tx.commands) {
    if (c.kind === "move_call") reject(`Sui transfer calls ${c.target}`);
    if (c.kind === "other") reject(`Sui transfer has unexpected command ${c.variant}`);
  }
  if (!sameAddress("sui", tx.sender, account.address)) reject("Sui sender is not this account");
  if (!sameAddress("sui", tx.gasOwner, account.address)) reject("Sui gas owner is not this account");
  if (unsigned.gasBudget !== undefined && tx.gasBudget > toBigIntStrict(unsigned.gasBudget, "gasBudget")) {
    reject("Sui gas budget exceeds the prepared budget");
  }

  const native = prepared.kind === "transfer";
  const splits = new Map<number, bigint[]>();
  tx.commands.forEach((c, i) => {
    if (c.kind !== "split_coins") return;
    if ((c.coin.kind === "gas") !== native) {
      reject(native ? "Sui native transfer does not split the gas coin" : "Sui token transfer spends the gas coin");
    }
    splits.set(i, c.amounts.map((a) => u64(pureInput(tx, a, "split amount"))));
  });

  const used = new Set<string>();
  let sent = 0n;
  for (const c of tx.commands) {
    if (c.kind !== "transfer_objects") continue;
    const to = pureInput(tx, c.address, "recipient");
    if (to.length !== 32 || !sameAddress("sui", `0x${bytesToHex(to)}`, prepared.to)) {
      reject("Sui recipient differs from summary");
    }
    for (const o of c.objects) {
      if (o.kind !== "result" && o.kind !== "nested") {
        reject("Sui transfer sends an object that is not a split coin");
      }
      const amounts = splits.get(o.index);
      const sub = o.kind === "nested" ? o.sub : 0;
      const amount = amounts?.[sub];
      if (amount === undefined || (o.kind === "result" && amounts!.length !== 1)) {
        reject("Sui transfer sends an object that is not a split coin");
      }
      const key = `${o.index}:${sub}`;
      if (used.has(key)) reject("Sui transfer sends the same coin twice");
      used.add(key);
      sent += amount;
    }
  }
  if (sent !== toBigIntStrict(prepared.value, "prepared value")) reject("Sui amount differs from summary");
}
