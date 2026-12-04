import { registerSqliteOpeners } from "./openers.js";
import { openExpoSqliteStore } from "./sqlite/expo.js";

registerSqliteOpeners({
  expo: async (db) => openExpoSqliteStore(db),
  web: async (options) => (await import("./sqlite/web.js")).openWebSqliteStore(options),
});

export * from "./api.js";
