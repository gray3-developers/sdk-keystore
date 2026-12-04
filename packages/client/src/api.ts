export { GrayClient, Wallets } from "./gray.js";
export type {
  GrayCreateOptions,
  WalletDuplicate,
  AddressMatch,
  OpenedWallet,
  DuplicatePolicy,
  CreateMoneroWalletOptions,
  RestoreMoneroWalletOptions,
} from "./gray.js";
export { WalletsMonero } from "./wallets-monero.js";
export { ChainsManager } from "./chains-manager.js";
export type { ChainSummary } from "./chains-manager.js";
export {
  listDerivationPaths,
  defaultFamilyPaths,
  defaultBitcoinDerivationPaths,
  bitcoinNativePath,
  bitcoinTypePaths,
  assertValidFamilyPaths,
  customPathForChain,
  chainHasCustomPath,
  BITCOIN_PATH_KEYS,
} from "./paths.js";
export type { DerivationPathEntry } from "./paths.js";
export {
  normalizeMnemonic,
  normalizePrivateKeyHex,
} from "./duplicates.js";
export { Wallet, WalletMoneroMeta } from "./wallet.js";
export type {
  WatchWalletOptions,
  ImportEvmKeystoreOptions,
  AccountSummary,
} from "./wallet.js";
export { Account, AccountMonero, resolveAccountMoneroScanStart } from "./account.js";
export type {
  ChainAddress,
  ActiveChainSelection,
  AccountMoneroSyncOptions,
  CreateSubaddressOptions,
} from "./account.js";
export { AccountMoneroSyncJob } from "./account.js";

export {
  generateMnemonic,
  mnemonicToSeed,
  validateMnemonic,
  strengthFromWordCount,
} from "./mnemonic.js";
export {
  defaultPath,
  deriveFromSeed,
  deriveFromPrivateKey,
  checksumEvm,
  parseIndexFromPath,
  resolveHdPlacement,
  DEFAULT_GRAM_WALLET_VERSION,
  gramWalletAddresses,
  gramAddressForVersion,
  matchGramWalletVersion,
  toNonBounceable,
  ensurePolkadotCrypto,
  POLKADOT_SS58_PREFIX,
  BITTENSOR_SS58_PREFIX,
  COSMOS_BECH32_PREFIX,
  ALGORAND_HD_COIN_TYPE,
  MONERO_HD_COIN_TYPE,
  encodeCashAddr,
  decodeCashAddr,
} from "./derive/derive.js";
export type { DerivedKey, GramWalletVersion, GramWalletAddresses } from "./derive/derive.js";
export {
  MoneroWallet,
  MoneroWalletMonero,
  MoneroAccount,
  MoneroAccountMonero,
  resolveMoneroRestoreHeight,
  type MoneroSyncProgress,
  type MoneroBalance,
  type MoneroOutputNote,
  type MoneroTransferItem,
  type MoneroPreparedTransfer,
  type MoneroSignedTransfer,
  type MoneroDaemonConnection,
  type MoneroRestoreDate,
  type MoneroWalletAccount,
  type MoneroWalletSubaddress,
  type MoneroAccountSummary,
} from "./monero-wallet.js";
export {
  deriveMoneroKeysFromSeed,
  deriveMoneroSubaddress,
  moneroKeysFromSpendSecret,
  moneroKeysToHex,
  moneroBip39Path,
  isValidMoneroAddressFormat,
  decodeMoneroAddress,
} from "./derive/monero.js";
export {
  detectMoneroSeedType,
  isPolyseedMnemonic,
  createPolyseed,
  decodePolyseed,
  type MoneroSeedType,
  type PolyseedDecoded,
  type CreatePolyseedOptions,
  POLYSEED_NUM_WORDS,
  LEGACY_MONERO_NUM_WORDS,
  POLYSEED_COIN,
  type PolyseedCoin,
} from "./monero/polyseed/index.js";
export {
  validateAddress,
  isValidAddress,
  normalizeAddress,
  assertValidAddress,
} from "./address.js";
export type { AddressValidation } from "./address.js";
export { detectAddress, detectPrivateKey } from "./detect.js";
export type {
  DetectAddressResult,
  DetectedAddressMatch,
  DetectPrivateKeyResult,
  DetectedPrivateKeyCandidate,
} from "./detect.js";
export { KeyVault } from "./vault.js";
export {
  signMessage,
  signEvmTransaction,
  chainSupportsLocalSign,
  chainSupportsMessageSign,
} from "./signing.js";
export type {
  SignMessageOptions,
  SignMessageResult,
  MessageSignStandard,
} from "./signing.js";
export { WORD_COUNT_TO_STRENGTH, FAMILY_PATH_KEYS } from "./types.js";
export type {
  MnemonicStrength,
  WalletAccount,
  CreateWalletOptions,
  ImportMnemonicOptions,
  ImportPrivateKeyOptions,
  AddAccountOptions,
  AddAccountsOptions,
  FamilyPaths,
  FamilyPathKey,
  BitcoinPathKey,
} from "./types.js";
export type {
  GrayStorage,
  GrayWalletMeta,
  GrayWalletSnapshot,
  GrayWalletKind,
  GrayWalletSecret,
  GrayStoredAccount,
  GrayStoredChain,
  GrayStoredMoneroState,
  GrayStoredSubaddress,
  AddressTypeEntry,
} from "./storage.js";
export { resolveWalletChains, isChainFamily } from "./wallet-chains.js";

export {
  signPreparedTransaction,
  encodeErc20Transfer,
  encodeErc20Approve,
  encodeErc721Transfer,
  buildErc20ApproveIntent,
  getEvmChainId,
  resolveEvmChainId,
  GRAY_TO_EVM_CHAIN_ID,
} from "./prepare/index.js";
export type {
  TxIntent,
  TxIntentKind,
  TransferIntent,
  TokenTransferIntent,
  NftTransferIntent,
  ContractCallIntent,
  FromRequestIntent,
  PreparedTx,
  EvmUnsignedTx,
  SignedTx,
} from "./prepare/types.js";

export {
  GrayError,
  isGrayError,
  isGrayChainId,
  listChains,
  getChain,
  requireChain,
  GRAY_CHAIN_IDS,
  supportsNft,
  supportsDefi,
  supportsSwap,
  TESTNET_CHAIN_IDS,
  isTestnetChain,
  getMainnetSibling,
  getTestnetSibling,
  assertCustomChain,
  isCustomChainId,
  isCustomChainDefinition,
  CustomChainRegistry,
  pathSlotsForFamily,
} from "@gray3/core";
export type {
  GrayChainId,
  ChainFamily,
  ChainEntry,
  PathSlots,
  CustomChainDefinition,
  RegisteredCustomChain,
  CustomChainSummary,
} from "@gray3/core";

export {
  detectPlatform,
  currentPlatform,
  type Platform,
} from "./platform/runtime.js";
export {
  getPlatformSupport,
  chainSupportsPlatform,
  type PlatformCapability,
  type FamilyPlatformSupport,
} from "./platform/support.js";
export { configureMonero, type ConfigureMoneroOptions } from "./platform/monero-config.js";
export { configureTon, type ConfigureTonOptions } from "./platform/ton.js";
export { stellarAddress } from "./derive/derive.js";
