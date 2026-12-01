export type {
  SignerType,
  WalletChain,
  Signer,
  ImportedWalletSigner,
  NativeWalletSigner,
  PasswordPolicy,
  DerivePasswordOptions,
  DerivePasswordResult,
} from './types.js'

export { DEFAULT_POLICY } from './types.js'

export { KeptexError } from './errors.js'
export type { KeptexErrorCode } from './errors.js'

export { deriveUserKey, deriveSiteKey, SCOPES } from './algorithm.js'

export {
  generateSecretKey,
  encodeRecoveryCode,
  decodeRecoveryCode,
  crc24,
  RECOVERY_CODE_SYMBOLS,
} from './secret-key.js'

export { derivePassword, derivePasswordFromUserKey } from './password.js'

export { policyRefusal } from './policy.js'
export type { PolicyRefusal } from './policy.js'

export { WalletSigner } from './signers/index.js'
export type { WalletSignerOptions } from './signers/index.js'
