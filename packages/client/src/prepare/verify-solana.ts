import {
  PublicKey,
  SystemInstruction,
  SystemProgram,
  Transaction,
  TransactionMessage,
  VersionedTransaction,
  type TransactionInstruction,
} from "@solana/web3.js";
import type { WalletAccount } from "../types.js";
import type { PreparedTx, TxIntent } from "./types.js";
import { reject, toBigIntStrict } from "./verify.js";

const COMPUTE_BUDGET = "ComputeBudget111111111111111111111111111111";
const MEMO = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const ASSOCIATED_TOKEN = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

export type ParsedSolanaTx =
  | { kind: "legacy"; tx: Transaction }
  | { kind: "versioned"; tx: VersionedTransaction };

/** Parse wire bytes as a legacy or v0 transaction. */
export function parseSolanaTransaction(raw: Uint8Array): ParsedSolanaTx {
  const buf = Uint8Array.from(raw);
  try {
    const vtx = VersionedTransaction.deserialize(buf);
    if (vtx.version === 0) return { kind: "versioned", tx: vtx };
  } catch {
    /* fall through to legacy */
  }
  try {
    return { kind: "legacy", tx: Transaction.from(buf) };
  } catch {
    return reject("Solana payload is not a serialized transaction");
  }
}

function u64LE(data: Uint8Array, offset: number): bigint {
  if (data.length < offset + 8) reject("Solana instruction data truncated");
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(data[offset + i]!);
  return v;
}

/**
 * Solana: fee payer must be this account and the only required signer.
 * Native / SPL transfers are decoded and must match the summary; other
 * kinds only get the fee-payer / signer checks.
 */
export function verifySolanaPrepared(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  parsed: ParsedSolanaTx;
  unsigned: Record<string, unknown>;
  intent?: TxIntent;
}): void {
  const { account, prepared, parsed, intent } = input;
  let feePayer: string | undefined;
  let numSigners: number;
  let instructions: TransactionInstruction[] | null = null;

  if (parsed.kind === "legacy") {
    feePayer = parsed.tx.feePayer?.toBase58();
    numSigners = parsed.tx.signatures.length;
    instructions = parsed.tx.instructions;
  } else {
    const msg = parsed.tx.message;
    feePayer = msg.staticAccountKeys[0]?.toBase58();
    numSigners = msg.header.numRequiredSignatures;
    if (msg.addressTableLookups.length === 0) {
      instructions = TransactionMessage.decompile(msg).instructions;
    }
  }

  if (feePayer !== account.address) reject("Solana fee payer is not this account");
  if (numSigners !== 1) reject("Solana transaction requires signers other than this account");

  if (prepared.kind !== "transfer" && prepared.kind !== "token_transfer") return;
  if (!instructions) reject("Solana transfer uses address lookup tables (not verifiable)");

  const summaryValue = toBigIntStrict(prepared.value, "prepared value");

  if (prepared.kind === "transfer") {
    let transfers = 0;
    for (const ix of instructions) {
      const program = ix.programId.toBase58();
      if (program === COMPUTE_BUDGET || program === MEMO) continue;
      if (!ix.programId.equals(SystemProgram.programId)) {
        reject(`Solana transfer calls unexpected program ${program}`);
      }
      if (SystemInstruction.decodeInstructionType(ix) !== "Transfer") {
        reject("Solana transfer contains a non-transfer System instruction");
      }
      const t = SystemInstruction.decodeTransfer(ix);
      if (t.fromPubkey.toBase58() !== account.address) reject("Solana transfer source is not this account");
      if (t.toPubkey.toBase58() !== prepared.to) reject("Solana recipient differs from summary");
      if (BigInt(t.lamports) !== summaryValue) reject("Solana lamports differ from summary");
      transfers++;
    }
    if (transfers !== 1) reject("Solana transfer must contain exactly one System transfer");
    return;
  }

  const wantMint =
    intent?.kind === "token_transfer"
      ? intent.token
      : typeof input.unsigned.token === "string"
        ? input.unsigned.token
        : undefined;
  let transfers = 0;
  for (const ix of instructions) {
    const program = ix.programId.toBase58();
    if (program === COMPUTE_BUDGET || program === MEMO) continue;
    if (program === ASSOCIATED_TOKEN) {
      if (ix.keys[0]?.pubkey.toBase58() !== account.address) {
        reject("Solana ATA creation payer is not this account");
      }
      continue;
    }
    if (program !== TOKEN && program !== TOKEN_2022) {
      reject(`Solana token transfer calls unexpected program ${program}`);
    }
    const data = ix.data;
    let mint: PublicKey | undefined;
    let dest: PublicKey | undefined;
    let owner: PublicKey | undefined;
    let amount: bigint;
    if (data[0] === 12 && data.length === 10) {
      mint = ix.keys[1]?.pubkey;
      dest = ix.keys[2]?.pubkey;
      owner = ix.keys[3]?.pubkey;
      amount = u64LE(data, 1);
    } else if (data[0] === 3 && data.length === 9) {
      dest = ix.keys[1]?.pubkey;
      owner = ix.keys[2]?.pubkey;
      amount = u64LE(data, 1);
      if (wantMint === undefined) reject("SPL Transfer without mint — cannot verify recipient");
      mint = new PublicKey(wantMint);
    } else {
      return reject("Solana token instruction is not Transfer/TransferChecked");
    }
    if (!mint || !dest || !owner) reject("Solana token instruction accounts missing");
    if (owner.toBase58() !== account.address) reject("SPL transfer authority is not this account");
    if (wantMint !== undefined && mint.toBase58() !== wantMint) reject("SPL mint differs from token");
    const [expectedAta] = PublicKey.findProgramAddressSync(
      [new PublicKey(prepared.to).toBuffer(), ix.programId.toBuffer(), mint.toBuffer()],
      new PublicKey(ASSOCIATED_TOKEN),
    );
    if (!dest.equals(expectedAta)) reject("SPL destination is not the recipient's token account");
    if (amount !== summaryValue) reject("SPL amount differs from summary");
    transfers++;
  }
  if (transfers !== 1) reject("Solana token transfer must contain exactly one SPL transfer");
}
