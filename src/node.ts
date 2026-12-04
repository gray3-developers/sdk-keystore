/**
 * Node-only SQLite helpers (better-sqlite3).
 * Prefer `GrayKeystore.create({ sqlite: { path }, password })` — no wrapper needed.
 */
export { openSqliteStore, wrapBetterSqlite3 } from "./sqlite/node.js";
