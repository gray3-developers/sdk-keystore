/**
 * Web / Chrome extension helpers (sql.js + IndexedDB).
 * Prefer: `GrayKeystore.create({ sqlite: { web: { name: "gray-wallets", wasmUrl } }, password })`
 */
export { openWebSqliteStore } from "./sqlite/web.js";
export type { WebSqliteOptions } from "./types.js";
