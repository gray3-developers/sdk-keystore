import { GrayError } from "@gray3/core";
import type { KeystoreAdapter } from "../types.js";

/**
 * Web `localStorage` adapter.
 * For production web apps prefer IndexedDB + a thin wrapper, or encrypt with a user password.
 */
export function localStorageAdapter(prefix = "gray"): KeystoreAdapter {
  const store = globalThis.localStorage;
  if (!store) {
    throw new GrayError({
      code: "unsupported_capability",
      message:
        "localStorage is not available in this environment — use memoryAdapter or a custom KeystoreAdapter",
    });
  }
  const p = `${prefix}:`;
  return {
    async getItem(key) {
      return store.getItem(p + key);
    },
    async setItem(key, value) {
      store.setItem(p + key, value);
    },
    async removeItem(key) {
      store.removeItem(p + key);
    },
    async getAllKeys() {
      const keys: string[] = [];
      for (let i = 0; i < store.length; i++) {
        const k = store.key(i);
        if (k?.startsWith(p)) keys.push(k.slice(p.length));
      }
      return keys;
    },
  };
}
