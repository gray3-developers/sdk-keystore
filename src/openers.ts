import { GrayError } from "@gray3/core";
import type { KeystoreStore } from "./store.js";
import type { ExpoSqliteDatabase } from "./sqlite/expo.js";
import type { WebSqliteOptions } from "./types.js";

/** SQLite backends available in this build, registered by the package entry point. */
export type SqliteOpeners = {
  path?: (path: string) => Promise<KeystoreStore>;
  expo?: (db: ExpoSqliteDatabase) => Promise<KeystoreStore>;
  web?: (options: WebSqliteOptions) => Promise<KeystoreStore>;
};

const openers: SqliteOpeners = {};

const HINTS: Record<keyof SqliteOpeners, string> = {
  path: "sqlite: { path } needs Node.js (better-sqlite3). Use sqlite: { web } in browsers or sqlite: { expo } in Expo.",
  web: "sqlite: { web } (sql.js + WebAssembly) is not available in this build. Use sqlite: { expo } in Expo / React Native.",
  expo: "sqlite: { expo } is not available in this build.",
};

/** @internal Called by `index*.ts`. */
export function registerSqliteOpeners(o: SqliteOpeners): void {
  Object.assign(openers, o);
}

/** @internal */
export function sqliteOpener<K extends keyof SqliteOpeners>(kind: K): NonNullable<SqliteOpeners[K]> {
  const open = openers[kind];
  if (!open) throw new GrayError({ code: "unsupported_capability", message: HINTS[kind] });
  return open as NonNullable<SqliteOpeners[K]>;
}
