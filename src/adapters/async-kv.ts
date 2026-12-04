import type { KeystoreAdapter } from "../types.js";

/**
 * Wrap any async KV (React Native AsyncStorage, expo-secure-store for small values,
 * Capacitor Preferences, etc.) into a KeystoreAdapter.
 *
 * @example
 * ```js
 * import AsyncStorage from "@react-native-async-storage/async-storage";
 * import { asyncKvAdapter } from "@gray3/keystore";
 *
 * const adapter = asyncKvAdapter({
 *   getItem: (k) => AsyncStorage.getItem(k),
 *   setItem: (k, v) => AsyncStorage.setItem(k, v),
 *   removeItem: (k) => AsyncStorage.removeItem(k),
 *   getAllKeys: () => AsyncStorage.getAllKeys(),
 * });
 * ```
 */
export function asyncKvAdapter(kv: {
  getItem: (key: string) => Promise<string | null>;
  setItem: (key: string, value: string) => Promise<void>;
  removeItem: (key: string) => Promise<void>;
  getAllKeys?: () => Promise<readonly string[] | string[]>;
  prefix?: string;
}): KeystoreAdapter {
  const prefix = kv.prefix ? `${kv.prefix}:` : "";
  return {
    async getItem(key) {
      return kv.getItem(prefix + key);
    },
    async setItem(key, value) {
      await kv.setItem(prefix + key, value);
    },
    async removeItem(key) {
      await kv.removeItem(prefix + key);
    },
    async getAllKeys() {
      if (!kv.getAllKeys) return [];
      const all = await kv.getAllKeys();
      if (!prefix) return [...all];
      return all
        .filter((k) => k.startsWith(prefix))
        .map((k) => k.slice(prefix.length));
    },
  };
}
