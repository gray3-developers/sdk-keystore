import { registerSqliteOpeners } from "./openers.js";
import { openExpoSqliteStore } from "./sqlite/expo.js";

registerSqliteOpeners({
  expo: async (db) => openExpoSqliteStore(db),
});

export * from "./api.js";
