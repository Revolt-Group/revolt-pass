/**
 * Revolt Pass - Canonical Domain & Cryptography Types
 * In accordance with docs/es/02-ARCHITECTURE.md / docs/en/02-ARCHITECTURE.md
 */

export interface RecoveryCode {
  code: string;
  used: boolean;
  created_at?: number;
}

export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512';

export type VaultItemType = 'totp' | 'login' | 'card' | 'note' | 'server_key' | 'identity';

export interface PasswordHistoryEntry {
  password: string;
  changed_at: number; // Unix timestamp in ms
}

export interface CustomField {
  id: string;
  name: string;
  value: string;
  is_secret?: boolean;
}

export interface LoginItemData {
  username?: string;
  password?: string;
  urls?: string[];
  totp_seed?: string; // Inline 2FA seed (Base32)
  custom_fields?: CustomField[];
  password_history?: PasswordHistoryEntry[]; // Max 5 previous passwords
}

export type CardBrand = 'visa' | 'mastercard' | 'amex' | 'discover' | 'other';

export interface CardItemData {
  cardholder_name?: string;
  card_number?: string;
  brand?: CardBrand;
  exp_month?: string; // '01'-'12'
  exp_year?: string; // '26'-'99' or '2026'
  cvv?: string;
  pin?: string;
  zip_code?: string;
}

export interface NoteItemData {
  title?: string;
  content_markdown?: string;
}

export interface ServerKeyItemData {
  host?: string;
  port?: number;
  username?: string;
  private_key?: string;
  public_key?: string;
  passphrase?: string;
  api_token?: string;
}

export interface IdentityItemData {
  first_name?: string;
  last_name?: string;
  id_number?: string;
  passport_number?: string;
  license_number?: string;
  birthdate?: string;
  email?: string;
  phone?: string;
  address?: string;
}

export interface VaultItem {
  id: string; // UUID v4
  type: VaultItemType;
  name?: string;
  issuer: string;
  account: string;
  secret: string; // Canonical Base32 (empty string '' for non-TOTP items without 2FA)
  digits: 6 | 8;
  period: number; // Rotation interval in seconds (default: 30)
  algorithm: TotpAlgorithm;
  recovery_codes?: RecoveryCode[];

  // Polymorphic item payload data (Milestone v2.0)
  login_data?: LoginItemData;
  card_data?: CardItemData;
  note_data?: NoteItemData;
  server_key_data?: ServerKeyItemData;
  identity_data?: IdentityItemData;

  // Organization & Trash Bin (Milestone v2.0)
  folder_id?: string;
  deleted_at?: number | null; // Soft-delete timestamp in ms, or null/undefined if active

  // Per-item symmetric key wrapping (Milestone v2.0 & foundation for v2.5 ECDH sharing)
  encrypted_key?: string; // Base64 wrapped 256-bit AES-GCM item key with IV: "${ivBase64}:${ciphertextBase64}"

  // In-memory metadata for items received/shared via ECDH P-384 (Milestone v2.5)
  shared_meta?: SharedItemMetadata;

  notes?: string;
  pinned?: boolean;
  tags?: string[];
  icon_url?: string; // External URL or data URL (base64) for custom logo
  created_at: number;
  updated_at: number;
}

/**
 * Access permission for a shared vault item (Milestone v2.5 / ADR-014).
 */
export type SharedItemPermission = 'read' | 'write';

/**
 * In-memory metadata attached to shared items in the UI.
 */
export interface SharedItemMetadata {
  shared_item_id: string;
  owner_username: string;
  recipient_username?: string;
  permissions: SharedItemPermission;
  is_received: boolean;
  version: number;
}

/**
 * Shared item record as stored in Cloudflare D1 (Zero-Knowledge).
 */
export interface SharedItemRecord {
  id: string; // 'shi_' + UUID v4
  owner_username: string;
  owner_ecdh_public_key?: string;
  recipient_username?: string;
  recipient_ecdh_public_key?: string;
  source_item_id?: string;
  encrypted_item: string; // Base64 ciphertext + auth tag (AES-GCM)
  item_iv: string; // Base64 IV of 12 bytes
  encrypted_item_key: string; // Base64 of wrapped item_key
  key_iv: string; // Base64 IV of key wrapping (12 bytes)
  permissions: SharedItemPermission;
  version: number;
  created_at: number;
  updated_at?: number;
  revoked_at?: number | null;
}

/**
 * Encrypted package ready for POST /api/shared-items.
 */
export interface SharedItemPackage {
  source_item_id: string;
  encrypted_item: string;
  item_iv: string;
  encrypted_item_key: string;
  key_iv: string;
}

/**
 * User ECDH P-384 key pair. The private key never leaves the client in plaintext.
 */
export interface UserECDHKeyPair {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
}

/**
 * Wrapped ECDH P-384 private key for encrypted persistence under masterKey.
 */
export interface WrappedECDHPrivateKey {
  encrypted_private_key: string; // Base64 PKCS#8 encrypted with AES-GCM under masterKey
  private_key_iv: string; // Base64 12-byte IV
  public_key_spki?: string; // Base64 SPKI public key
}

export interface VaultSnapshotInfo {
  id: number;
  user_id: string;
  vault_version: number;
  created_at: number;
}

export interface Folder {
  id: string;
  user_id: string;
  name: string;
  created_at: number;
}

export interface DecryptedVault {
  version: number;
  items: VaultItem[];
  exported_at?: number;
  ecdh_public_key?: string;
  wrapped_ecdh_private_key?: WrappedECDHPrivateKey;
}

export interface EncryptedVaultPayload {
  user_id: string;
  encrypted_blob: string; // Base64 of ciphertext + auth tag
  iv: string; // Base64 of 12 bytes
  version: number;
  updated_at: number;
}

export type SyncStatus = 'synced' | 'dirty' | 'syncing' | 'conflict' | 'error';

export interface LocalVaultRecord extends EncryptedVaultPayload {
  sync_status: SyncStatus;
  last_sync_attempt?: number;
  sync_error_message?: string;
}

export interface LocalUserConfig {
  user_id: string;
  username: string;
  kdf_salt: string;
  kdf_algorithm?: 'pbkdf2' | 'argon2id';
  session_token?: string;
  device_name?: string;
  passkey_name?: string;
  webauthn_credential_id?: string;
  wrapped_master_key?: string;
  ecdh_public_key?: string;
  wrapped_ecdh_private_key?: WrappedECDHPrivateKey;
  ecdh_private_synced?: boolean;
  cached_folders?: Array<{ id: string; encrypted_name: string; created_at: number }>;
  auto_lock_minutes: number;
  clipboard_clear_seconds: number;
}

export interface SessionInfo {
  id: string;
  user_id: string;
  device_name: string;
  user_agent?: string;
  ip_country?: string;
  last_active_at: number;
  created_at: number;
  expires_at: number;
  is_revoked: number;
  is_current?: boolean;
}

export interface PasskeyInfo {
  id: string;
  user_id: string;
  name: string;
  device_name?: string;
  created_at: number;
  last_used_at?: number;
  is_revoked: number;
}

export interface AuditLogItem {
  id: number;
  user_id: string;
  event_type: string;
  device_name?: string;
  ip_country?: string;
  metadata?: string;
  created_at: number;
}

export interface ActiveSessionState {
  isUnlocked: boolean;
  masterKey: CryptoKey | null;
  timeDriftOffsetMs: number;
  lastActivityTimestamp: number;
}

