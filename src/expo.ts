/**
 * Expo helpers — wrap `expo-sqlite` so app code stays simple.
 *
 * Prefer: `GrayKeystore.create({ sqlite: { expo: db }, password })`
 */
export {
  wrapExpoSqlite,
  openExpoSqliteStore,
  type ExpoSqliteDatabase,
} from "./sqlite/expo.js";
