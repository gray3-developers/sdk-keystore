import { cjsInterop, type TonModules } from "./ton.js";

/** Dynamic import used by the Node and browser runtimes only (not React Native). */
export async function importTon(): Promise<TonModules> {
  const [core, v4, v5] = await Promise.all([
    import("@ton/core"),
    import("@ton/ton/dist/wallets/v4/WalletContractV4.js"),
    import("@ton/ton/dist/wallets/v5r1/WalletContractV5R1.js"),
  ]);
  return {
    core: cjsInterop(core, "Cell"),
    WalletContractV4: cjsInterop(v4, "WalletContractV4").WalletContractV4,
    WalletContractV5R1: cjsInterop(v5, "WalletContractV5R1").WalletContractV5R1,
  };
}
