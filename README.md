# @gray3/keystore

Encrypted wallet storage for [`@gray3/client`](https://www.npmjs.com/package/@gray3/client).
Secrets are sealed with scrypt + XChaCha20-Poly1305; addresses, labels and paths
are kept as plaintext rows so wallet lists load without unlocking.

Backends: SQLite on Node (better-sqlite3), Expo (expo-sqlite), browser /
extension (sql.js + IndexedDB), or any key-value store (localStorage,
AsyncStorage, memory).

Full documentation: <https://docs.gray3.io> · this package: <https://docs.gray3.io/sdks/keystore/what-it-stores>

## Install

```sh
npm install @gray3/keystore @gray3/client
```

`@gray3/core` is installed automatically. `@gray3/client` is a peer dependency, so install it alongside. Pick one SQLite driver for your platform (below); it is optional and not bundled.

ESM only. The SQLite drivers are optional peer dependencies — install the one
for your platform (see [Platforms](#platforms)).

## Platforms

The package `exports` pick a build: `react-native` → `dist/index.native.js`,
`browser` / `worker` → `dist/index.browser.js`, `node` / `import` →
`dist/index.js`. Each build only reaches the SQLite driver its platform can
run; asking for another one throws `GrayError` `unsupported_capability`.

| Backend | Node.js | Browser / extension | React Native / Expo |
|---------|---------|---------------------|---------------------|
| `sqlite: { path }` (better-sqlite3) | ✅ | ❌ | ❌ |
| `sqlite: { web }` (sql.js + IndexedDB) | ✅ | ✅ | ❌ (needs WebAssembly) |
| `sqlite: { expo }` (expo-sqlite) | — | — | ✅ |
| `sqlite: { driver }`, KV adapters | ✅ | ✅ | ✅ |

- **Node.js 20+**: `npm install better-sqlite3`.
- **Expo / React Native**: `npx expo install expo-sqlite react-native-get-random-values`,
  with the polyfill import order from the `@gray3/client` README ("Expo / React
  Native"). On Expo SDK 51–52 set `config.resolver.unstable_enablePackageExports = true`
  in `metro.config.js` so `@gray3/keystore/expo` resolves (default on SDK 53+).
- **Web (Vite, Next.js client components)**: `npm install sql.js`, then host
  `sql-wasm.wasm` yourself (it is never fetched from a CDN):
  - Vite: `import wasmUrl from "sql.js/dist/sql-wasm.wasm?url";` and pass `wasmUrl`.
  - Next.js: copy `node_modules/sql.js/dist/sql-wasm.wasm` to `public/` and pass
    `wasmUrl: "/sql-wasm.wasm"`. `transpilePackages` is not needed.
- **Chrome extension (MV3)**: ship `sql-wasm.wasm` in the extension and pass
  `wasmUrl: chrome.runtime.getURL("sql-wasm.wasm")`; allow WebAssembly with
  `"extension_pages": "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'"`.
  Service workers have no `localStorage`: use `sqlite: { web }` or
  `asyncKvAdapter` over `chrome.storage.local`.

`@gray3/keystore/node`, `/expo` and `/web` export the low-level helpers
(`openSqliteStore`, `wrapExpoSqlite`, `openWebSqliteStore`); `@gray3/keystore/web`
and `/expo` never import Node builtins.

## What is encrypted

| Data | Stored as |
|------|-----------|
| Mnemonic, BIP-39 passphrase, private key, Monero seed | Sealed envelope |
| Labels, addresses, derivation paths, enabled chains, Monero cache | Plaintext rows |

Envelope format (v2): scrypt (N = 2^17, r = 8, p = 1 by default) derives a
32-byte key; XChaCha20-Poly1305 encrypts the secret with the associated data
`gray-keystore:v2:<walletId>:<kind>`, so an envelope cannot be moved onto a
different wallet. Envelopes with scrypt parameters outside N 2^14–2^20, r ≤ 16,
p ≤ 4 (≤ 1 GiB) are refused. Only v2 envelopes open.

## Usage

### Node

```js
// npm install better-sqlite3
import { GrayKeystore } from "@gray3/keystore";
import { GrayClient } from "@gray3/client";

const keystore = await GrayKeystore.create({
  sqlite: { path: "./gray-wallets.db" },
  password: pin,
});
const client = await GrayClient.create({ storage: keystore });
await client.wallets.create({ label: "Main", password: pin });
```

### Expo

```js
import * as SQLite from "expo-sqlite";

await GrayKeystore.create({
  sqlite: { expo: SQLite.openDatabaseSync("gray-wallets.db") },
  password: pin,
});
```

### Browser / Chrome extension

The sql.js WASM file is never fetched from a CDN. Ship `sql-wasm.wasm`
(from `sql.js/dist/`) with your app and point to it:

```js
await GrayKeystore.create({
  sqlite: { web: { name: "gray-wallets", wasmUrl: "/assets/sql-wasm.wasm" } },
  password: pin,
});
```

Writes are flushed to IndexedDB before `putWallet` / `deleteWallet` resolve;
call `await keystore.close()` when tearing down.

### Key-value adapters

```js
import { localStorageAdapter, asyncKvAdapter, memoryAdapter } from "@gray3/keystore";

await GrayKeystore.create({ adapter: localStorageAdapter(), password: pin });

// Chrome extension service worker
await GrayKeystore.create({
  adapter: asyncKvAdapter({
    getItem: async (k) => (await chrome.storage.local.get(k))[k] ?? null,
    setItem: (k, v) => chrome.storage.local.set({ [k]: v }),
    removeItem: (k) => chrome.storage.local.remove(k),
    getAllKeys: async () => Object.keys(await chrome.storage.local.get(null)),
  }),
  password: pin,
});
```

KV mode stores the wallet list as one value and serializes updates within a
process. Use SQLite for large wallet lists or when several processes share the
store.

## Unlocking

`GrayClient` unlocks the keystore with the `password` you pass to wallet
operations; apps normally do not call `unlock` themselves.

- **Password mode** (`password`): the first unlock of an empty store enrolls a
  password verifier. Later unlocks — including `unlock()` while already
  unlocked — must match it, or throw `unauthorized`.
- **Key mode** (`encryptionKey`, 32 bytes): the first unlock uses the key given to
  `create()`. After `lock()`, call `await keystore.unlockWithKey(key)`.
- **Master-key mode** (no password or key): a random key is kept in
  `masterKeyAdapter` — pass a Keychain / SecureStore-backed adapter. Storing it in
  the same store as the sealed data requires `insecure: true` (development only).
  If the master key is missing while sealed data exists, unlock fails rather
  than creating a new key.
- **`encryption: false`**: secrets are stored in plaintext. Never use in production.

`lock()` zeroizes cached keys. `reset({ password })` wipes every wallet (password
mode only).

## API

`GrayKeystore`: `create(options)`, `unlock(password?)`, `unlockWithKey(key)`,
`lock()`, `close()`, `isLocked`, `encryptionEnabled`, `listWallets()`,
`listAccounts(walletId)`, `getWallet(id)`, `putWallet(snapshot)`,
`deleteWallet(id)`, `renameWallet(id, label)`, `reset({ password })`.

Lower level: `sealSecret(json, mode, { walletId, kind })`,
`openSecret(envelope, mode, context)`, `deriveKeyFromPassword`,
`assertScryptParams`, `KeystoreDb`, `SqliteKeystoreStore`. Node helpers live
in `@gray3/keystore/node`, Expo in `@gray3/keystore/expo`, web in
`@gray3/keystore/web`.

## Documentation

- [What it stores](https://docs.gray3.io/sdks/keystore/what-it-stores)
- [Encryption](https://docs.gray3.io/sdks/keystore/encrypt)
- [Node.js](https://docs.gray3.io/sdks/keystore/node)
- [Web](https://docs.gray3.io/sdks/keystore/web)
- [Expo](https://docs.gray3.io/sdks/keystore/expo)
- [Backup](https://docs.gray3.io/sdks/keystore/backup)
- [Threat model](https://docs.gray3.io/sdks/keystore/threat-model)

Questions or bugs: <https://console.gray3.io> → Support.

## License

MIT — see [LICENSE](./LICENSE).
