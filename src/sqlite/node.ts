import Database from "better-sqlite3";
import type { SqliteDriver, SqliteStatement } from "./schema.js";
import { SqliteKeystoreStore } from "./store.js";

/**
 * Open a file-backed SQLite store (Node — better-sqlite3).
 * Used by `GrayKeystore.create({ sqlite: { path } })`.
 */
export function openSqliteStore(path: string): SqliteKeystoreStore {
  const raw = new Database(path);
  raw.pragma("journal_mode = WAL");
  raw.pragma("foreign_keys = ON");
  return new SqliteKeystoreStore(wrapBetterSqlite3(raw), {
    close: () => {
      raw.close();
    },
  });
}

/** Wrap better-sqlite3 Database into SqliteDriver. */
export function wrapBetterSqlite3(db: Database.Database): SqliteDriver {
  return {
    exec(sql) {
      db.exec(sql);
    },
    prepare(sql): SqliteStatement {
      const stmt = db.prepare(sql);
      return {
        run: (...params: unknown[]) => stmt.run(...params),
        get: (...params: unknown[]) => stmt.get(...params),
        all: (...params: unknown[]) => stmt.all(...params),
      };
    },
    transaction(fn) {
      return db.transaction(fn)();
    },
  };
}
