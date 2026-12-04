import { registerSqliteOpeners } from "./openers.js";
import { openExpoSqliteStore } from "./sqlite/expo.js";

registerSqliteOpeners({
  path: async (path) => (await import("./sqlite/node.js")).openSqliteStore(path),
  expo: async (db) => openExpoSqliteStore(db),
  web: async (options) => (await import("./sqlite/web.js")).openWebSqliteStore(options),
});

export * from "./api.js";
