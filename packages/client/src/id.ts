import { secureRandomBytes } from "./platform/globals.js";

/** Random id `prefix_<20 hex>` from the platform CSPRNG (fails closed when unavailable). */
export function newId(prefix: string): string {
  const bytes = secureRandomBytes(10);
  return `${prefix}_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}
