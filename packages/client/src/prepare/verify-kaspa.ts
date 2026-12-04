import { bytesToHex } from "../util.js";
import type { WalletAccount } from "../types.js";
import type { PreparedTx } from "./types.js";
import { reject, toBigIntStrict } from "./verify.js";

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS = [0x98f2bc8e61n, 0x79b76d99e2n, 0xf33e5fb3c4n, 0xae2eabe2a8n, 0x1e4f43e470n];

function polymod(values: number[]): bigint {
  let c = 1n;
  for (const d of values) {
    const c0 = c >> 35n;
    c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(d);
    for (let i = 0; i < 5; i++) if ((c0 >> BigInt(i)) & 1n) c ^= GENERATORS[i]!;
  }
  return c ^ 1n;
}

/**
 * Kaspa address → script public key hex (`version ‖ script`, as in kaspa-wasm safe JSON).
 * Version byte 0 = Schnorr P2PK, 1 = ECDSA P2PK, 8 = P2SH.
 */
export function kaspaScriptPublicKey(address: string): string {
  const [prefix, data] = address.trim().toLowerCase().split(":");
  if (!prefix || !data || data.length < 9) reject("Kaspa address is malformed");
  const five = Array.from(data, (ch) => {
    const v = CHARSET.indexOf(ch);
    if (v < 0) reject("Kaspa address is malformed");
    return v;
  });
  const checksumInput = [...Array.from(prefix, (ch) => ch.charCodeAt(0) & 0x1f), 0, ...five];
  if (polymod(checksumInput) !== 0n) reject("Kaspa address checksum is invalid");

  const bytes: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const v of five.slice(0, -8)) {
    acc = (acc << 5) | v;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
  }
  const [version, ...payload] = bytes;
  const key = bytesToHex(Uint8Array.from(payload));
  if (version === 0 && payload.length === 32) return `000020${key}ac`;
  if (version === 1 && payload.length === 33) return `000021${key}ab`;
  if (version === 8 && payload.length === 32) return `0000aa20${key}87`;
  return reject("Kaspa address type is not supported");
}

type KaspaSafeTx = {
  inputs?: Array<{ utxo?: { amount?: string; scriptPublicKey?: string } }>;
  outputs?: Array<{ value?: string; scriptPublicKey?: string }>;
  subnetworkId?: string;
  payload?: string;
};

/**
 * Kaspa: every input spends this account's UTXOs; outputs pay exactly `value` to the summary
 * recipient and everything else back to this account (change); fee (inputs − outputs) no
 * higher than the prepared fee; native subnetwork, no payload.
 */
export function verifyKaspaPrepared(input: {
  account: WalletAccount;
  prepared: PreparedTx;
  unsignedTxJson: string;
  unsigned: Record<string, unknown>;
}): void {
  const { account, prepared, unsigned } = input;
  if (prepared.kind !== "transfer") reject(`Kaspa ${prepared.kind} payloads cannot be verified`);
  let tx: KaspaSafeTx;
  try {
    tx = JSON.parse(input.unsignedTxJson) as KaspaSafeTx;
  } catch {
    return reject("Kaspa payload is not JSON");
  }
  if (tx.payload || (tx.subnetworkId && !/^0+$/.test(tx.subnetworkId))) {
    reject("Kaspa transaction is not a plain transfer");
  }
  const own = kaspaScriptPublicKey(account.address);
  const recipient = kaspaScriptPublicKey(prepared.to);
  const inputs = tx.inputs ?? [];
  const outputs = tx.outputs ?? [];
  if (!inputs.length || !outputs.length) reject("Kaspa transaction has no inputs or outputs");

  let spent = 0n;
  for (const i of inputs) {
    if (i.utxo?.scriptPublicKey?.toLowerCase() !== own) reject("Kaspa input is not this account's UTXO");
    spent += toBigIntStrict(i.utxo.amount, "input amount");
  }
  let paid = 0n;
  let total = 0n;
  for (const o of outputs) {
    const spk = o.scriptPublicKey?.toLowerCase();
    const amount = toBigIntStrict(o.value, "output value");
    total += amount;
    if (spk === recipient && recipient !== own) paid += amount;
    else if (spk !== own) reject("Kaspa output pays an unexpected address");
  }
  const value = toBigIntStrict(prepared.value, "prepared value");
  if (recipient === own ? total - value < 0n : paid !== value) reject("Kaspa amount differs from summary");
  if (total > spent) reject("Kaspa outputs exceed inputs");
  if (unsigned.fee !== undefined && spent - total > toBigIntStrict(unsigned.fee, "prepared fee")) {
    reject("Kaspa fee exceeds the prepared fee");
  }
}
