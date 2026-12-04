import type { SqliteDriver, SqliteStatement } from "./schema.js";
import { SqliteKeystoreStore } from "./store.js";

/**
 * Minimal sync surface of expo-sqlite `SQLiteDatabase` (no expo dependency).
 * Pass `SQLite.openDatabaseSync("gray-wallets.db")` here.
 */
export type ExpoSqliteDatabase = {
  execSync(source: string): void;
  prepareSync(source: string): {
    executeSync: (...params: unknown[]) => {
      getFirstSync: <T = unknown>() => T | null;
      getAllSync: <T = unknown>() => T[];
    };
  };
};

/**
 * Wrap an expo-sqlite DB into a Gray SqliteDriver.
 *
 * @example
 * ```js
 * import * as SQLite from "expo-sqlite";
 * import { wrapExpoSqlite } from "@gray3/keystore/expo";
 *
 * const driver = wrapExpoSqlite(SQLite.openDatabaseSync("gray-wallets.db"));
 * await GrayKeystore.create({ sqlite: { driver }, password: pin });
 * // or simply: sqlite: { expo: SQLite.openDatabaseSync("gray-wallets.db") }
 * ```
 */
export function wrapExpoSqlite(db: ExpoSqliteDatabase): SqliteDriver {
  return {
    exec(sql) {
      db.execSync(sql);
    },
    prepare(sql): SqliteStatement {
      const stmt = db.prepareSync(sql);
      return {
        run: (...params: unknown[]) => {
          stmt.executeSync(...params);
        },
        get: (...params: unknown[]) =>
          stmt.executeSync(...params).getFirstSync() ?? undefined,
        all: (...params: unknown[]) => stmt.executeSync(...params).getAllSync(),
      };
    },
    transaction(fn) {
      db.execSync("BEGIN");
      try {
        const result = fn();
        db.execSync("COMMIT");
        return result;
      } catch (err) {
        db.execSync("ROLLBACK");
        throw err;
      }
    },
  };
}

/** Open a Gray SQLite store from an expo-sqlite database handle. */
export function openExpoSqliteStore(db: ExpoSqliteDatabase): SqliteKeystoreStore {
  return new SqliteKeystoreStore(wrapExpoSqlite(db));
}
