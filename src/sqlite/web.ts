import initSqlJs, { type Database, type SqlJsStatic } from "sql.js";
import { GrayError } from "@gray3/core";
import type { SqliteDriver, SqliteStatement } from "./schema.js";
import { SqliteKeystoreStore } from "./store.js";
import type { WebSqliteOptions } from "../types.js";

const IDB_NAME = "gray-keystore-sqlite";
const IDB_STORE = "databases";
const FLUSH_DELAY_MS = 50;

const sqlJsByLocation = new Map<string, Promise<SqlJsStatic>>();

function resolveLocateFile(options: WebSqliteOptions): {
  cacheKey: string;
  locateFile: (file: string) => string;
} {
  if (options.locateFile) {
    return { cacheKey: `fn:${options.locateFile.toString()}`, locateFile: options.locateFile };
  }
  if (options.wasmUrl) {
    const url = options.wasmUrl;
    return { cacheKey: `url:${url}`, locateFile: () => url };
  }
  throw new GrayError({
    code: "invalid_argument",
    message:
      "sqlite: { web } requires wasmUrl (URL of sql-wasm.wasm served by your app) or locateFile",
  });
}

function loadSqlJs(options: WebSqliteOptions): Promise<SqlJsStatic> {
  const { cacheKey, locateFile } = resolveLocateFile(options);
  let p = sqlJsByLocation.get(cacheKey);
  if (!p) {
    p = initSqlJs({ locateFile });
    sqlJsByLocation.set(cacheKey, p);
    p.catch(() => sqlJsByLocation.delete(cacheKey));
  }
  return p;
}

/** Minimal IndexedDB typings — avoid requiring DOM lib on the whole package. */
type IdbReq<T> = {
  result: T;
  error: Error | null;
  onsuccess: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onupgradeneeded: ((ev: unknown) => void) | null;
  oncomplete: ((ev: unknown) => void) | null;
};
type IdbDb = {
  objectStoreNames: { contains(name: string): boolean };
  createObjectStore(name: string): unknown;
  close(): void;
  transaction(
    store: string,
    mode: "readonly" | "readwrite",
  ): {
    objectStore(name: string): {
      get(key: string): IdbReq<unknown>;
      put(value: unknown, key: string): unknown;
    };
    error: Error | null;
    oncomplete: ((ev: unknown) => void) | null;
    onerror: ((ev: unknown) => void) | null;
    onabort: ((ev: unknown) => void) | null;
  };
};

function getIndexedDb(): {
  open(name: string, version: number): IdbReq<IdbDb>;
} {
  const idb = (globalThis as { indexedDB?: { open: Function } }).indexedDB;
  if (!idb) {
    throw new GrayError({
      code: "unsupported_capability",
      message: "sqlite: { web } requires IndexedDB (browser or extension page)",
    });
  }
  return idb as { open(name: string, version: number): IdbReq<IdbDb> };
}

function idbError(message: string, cause: unknown): GrayError {
  return new GrayError({
    code: "internal",
    message: `${message}${cause instanceof Error ? `: ${cause.message}` : ""}`,
    httpStatus: 500,
  });
}

function openIdb(): Promise<IdbDb> {
  return new Promise((resolve, reject) => {
    const req = getIndexedDb().open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(idbError("IndexedDB open failed", req.error));
  });
}

function idbGet(db: IdbDb, name: string): Promise<Uint8Array | null> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readonly");
    const req = tx.objectStore(IDB_STORE).get(name);
    req.onsuccess = () => {
      const v = req.result;
      resolve(v instanceof Uint8Array ? v : v ? new Uint8Array(v as ArrayBuffer) : null);
    };
    req.onerror = () => reject(idbError("IndexedDB read failed", req.error));
  });
}

function idbSet(db: IdbDb, name: string, data: Uint8Array): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readwrite");
    tx.objectStore(IDB_STORE).put(data, name);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(idbError("IndexedDB write failed", tx.error));
    tx.onabort = () => reject(idbError("IndexedDB write aborted", tx.error));
  });
}

function wrapSqlJs(db: Database, persist: () => void): SqliteDriver {
  return {
    exec(sql) {
      db.run(sql);
      persist();
    },
    prepare(sql): SqliteStatement {
      const stmt = db.prepare(sql);
      return {
        run: (...params: unknown[]) => {
          stmt.bind(params as never[]);
          stmt.step();
          stmt.reset();
          persist();
        },
        get: (...params: unknown[]) => {
          stmt.bind(params as never[]);
          const row = stmt.step() ? stmt.getAsObject() : undefined;
          stmt.reset();
          return row;
        },
        all: (...params: unknown[]) => {
          stmt.bind(params as never[]);
          const rows: Record<string, unknown>[] = [];
          while (stmt.step()) rows.push(stmt.getAsObject());
          stmt.reset();
          return rows;
        },
      };
    },
    transaction(fn) {
      db.run("BEGIN");
      try {
        const result = fn();
        db.run("COMMIT");
        persist();
        return result;
      } catch (err) {
        db.run("ROLLBACK");
        throw err;
      }
    },
  };
}

/**
 * Open a browser / Chrome-extension SQLite store (sql.js + IndexedDB).
 * Used by `GrayKeystore.create({ sqlite: { web: { name, wasmUrl } } })`.
 *
 * Writes are batched to IndexedDB; `GrayKeystore` awaits `flush()` after every
 * write, and `close()` flushes before releasing the database.
 */
export async function openWebSqliteStore(
  options: WebSqliteOptions,
): Promise<SqliteKeystoreStore> {
  if (typeof options !== "object" || options === null || !options.name) {
    throw new GrayError({
      code: "invalid_argument",
      message: "sqlite: { web } expects { name, wasmUrl | locateFile }",
    });
  }
  getIndexedDb();
  const SQL = await loadSqlJs(options);
  const idb = await openIdb();
  const name = options.name;
  const existing = await idbGet(idb, name);
  const db = existing ? new SQL.Database(existing) : new SQL.Database();

  let timer: ReturnType<typeof setTimeout> | null = null;
  let dirty = false;
  let writing: Promise<void> = Promise.resolve();
  let backgroundError: unknown = null;

  const writeNow = (): Promise<void> => {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (dirty) {
      dirty = false;
      const data = db.export();
      writing = writing
        .catch(() => undefined)
        .then(() => idbSet(idb, name, data))
        .catch((err: unknown) => {
          dirty = true;
          throw err;
        });
    }
    return writing;
  };

  const flush = async (): Promise<void> => {
    await writeNow();
    if (backgroundError) {
      const err = backgroundError;
      backgroundError = null;
      throw err;
    }
  };

  const persist = () => {
    dirty = true;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      writeNow().catch((err: unknown) => {
        backgroundError = err;
      });
    }, FLUSH_DELAY_MS);
  };

  return new SqliteKeystoreStore(wrapSqlJs(db, persist), {
    flush,
    close: () => {
      db.close();
      idb.close();
    },
  });
}
