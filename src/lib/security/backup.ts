/**
 * Cryptographic Backup and Migration Module (Backup & Restore)
 *
 * Provides vault export in two variants:
 * 1. Encrypted Backup (Recommended): Symmetric AES-256-GCM encryption with current Master Key.
 *    Fully safe for storage in cloud, USB, or local disk.
 * 2. Plaintext Backup: Human-readable JSON export with risk confirmation for migration
 *    to other managers or cold storage in air-gapped environments.
 *
 * Provides import with comprehensive schema validation and reconciliation (merge or replace).
 */

import type { Folder, VaultItem } from '../../types/vault';
import { base64ToBytes, encryptVault, decryptVault } from '../crypto/vault';
import { deriveMasterKeyDirect, type KdfAlgorithm } from '../crypto/kdfCore';

export interface EncryptedBackupPayload {
  format: 'revolt-pass-backup-encrypted';
  version: number;
  salt: string;
  kdf_algorithm?: KdfAlgorithm;
  iv: string;
  encryptedBlob: string;
  exported_at: string;
  item_count: number;
}

export interface PlaintextBackupPayload {
  format: 'revolt-pass-backup-plaintext';
  version: number;
  exported_at: string;
  items: VaultItem[];
  folders?: Array<{ id: string; name: string; created_at: number }>;
}

/**
 * Exports vault in an AES-GCM-256 encrypted package.
 */
export async function exportEncryptedBackup(
  items: VaultItem[],
  masterKey: CryptoKey,
  salt: string,
  version = 1,
  kdfAlgorithm: KdfAlgorithm = 'argon2id'
): Promise<string> {
  const encResult = await encryptVault(items, masterKey, version);

  const payload: EncryptedBackupPayload = {
    format: 'revolt-pass-backup-encrypted',
    version,
    salt,
    kdf_algorithm: kdfAlgorithm,
    iv: encResult.iv,
    encryptedBlob: encResult.encryptedBlob,
    exported_at: new Date().toISOString(),
    item_count: items.length,
  };

  return JSON.stringify(payload, null, 2);
}

/**
 * Exports vault in plaintext JSON format.
 */
export function exportPlaintextBackup(
  items: VaultItem[],
  version = 1,
  folders?: Folder[]
): string {
  const payload: PlaintextBackupPayload = {
    format: 'revolt-pass-backup-plaintext',
    version,
    exported_at: new Date().toISOString(),
    items,
    ...(folders && folders.length > 0
      ? {
          folders: folders.map((f) => ({
            id: f.id,
            name: f.name,
            created_at: f.created_at,
          })),
        }
      : {}),
  };

  return JSON.stringify(payload, null, 2);
}

/**
 * Detects the format of a backup file.
 */
export function detectBackupFormat(jsonString: string): 'encrypted' | 'plaintext' | 'invalid' {
  try {
    const parsed = JSON.parse(jsonString);
    if (parsed && typeof parsed === 'object') {
      if (
        parsed.format === 'revolt-pass-backup-encrypted' &&
        parsed.encryptedBlob &&
        parsed.iv
      ) {
        return 'encrypted';
      }
      if (
        (parsed.format === 'revolt-pass-backup-plaintext' && Array.isArray(parsed.items)) ||
        Array.isArray(parsed.items) ||
        Array.isArray(parsed)
      ) {
        return 'plaintext';
      }
    }
  } catch {
    return 'invalid';
  }
  return 'invalid';
}

/**
 * Decrypts and imports an encrypted backup file.
 * First attempts decryption with the active session `masterKey`. If that fails (e.g. backup
 * came from another account, instance, or prior KDF salt) and `backupPassword` is provided,
 * derives the backup key from `backupPassword` + `parsed.salt` using `parsed.kdf_algorithm`
 * (with automatic PBKDF2/Argon2id fallback for legacy backups).
 */
export async function importEncryptedBackup(
  jsonString: string,
  masterKey: CryptoKey | null,
  backupPassword?: string
): Promise<VaultItem[]> {
  const parsed = JSON.parse(jsonString) as EncryptedBackupPayload;
  if (!parsed.encryptedBlob || !parsed.iv) {
    throw new Error('Invalid encrypted backup format: missing iv or encryptedBlob fields');
  }

  let decryptedItems: VaultItem[];
  try {
    if (!masterKey) {
      throw new Error('NO_ACTIVE_MASTER_KEY');
    }
    decryptedItems = await decryptVault(parsed.encryptedBlob, parsed.iv, masterKey);
  } catch (primaryErr) {
    if (!backupPassword || !parsed.salt) {
      const err = new Error('BACKUP_PASSWORD_REQUIRED');
      (err as Error & { cause?: unknown }).cause = primaryErr;
      throw err;
    }

    const saltBytes = base64ToBytes(parsed.salt);
    const candidates: KdfAlgorithm[] = parsed.kdf_algorithm
      ? [parsed.kdf_algorithm, parsed.kdf_algorithm === 'argon2id' ? 'pbkdf2' : 'argon2id']
      : ['argon2id', 'pbkdf2'];

    let recovered: VaultItem[] | null = null;
    for (const algo of candidates) {
      try {
        const derivedKey = await deriveMasterKeyDirect(backupPassword, saltBytes, {
          algorithm: algo,
        });
        recovered = await decryptVault(parsed.encryptedBlob, parsed.iv, derivedKey);
        break;
      } catch {
        // Try next candidate KDF
      }
    }

    if (!recovered) {
      throw new Error('Invalid backup password or corrupted encrypted backup');
    }
    decryptedItems = recovered;
  }

  validateItemsSchema(decryptedItems);
  return decryptedItems;
}

/**
 * Imports and validates a plaintext backup file.
 */
export function importPlaintextBackup(jsonString: string): VaultItem[] {
  const parsed = JSON.parse(jsonString);
  let itemsToValidate: VaultItem[];

  if (parsed.format === 'revolt-pass-backup-plaintext' && Array.isArray(parsed.items)) {
    itemsToValidate = parsed.items;
  } else if (Array.isArray(parsed.items)) {
    itemsToValidate = parsed.items;
  } else if (Array.isArray(parsed)) {
    itemsToValidate = parsed;
  } else {
    throw new Error('Unrecognized plaintext backup format');
  }

  validateItemsSchema(itemsToValidate);
  return itemsToValidate;
}

const VALID_VAULT_ITEM_TYPES = new Set([
  'totp',
  'login',
  'card',
  'note',
  'server_key',
  'identity',
]);

/**
 * Validates that data structure contains required VaultItem fields across all polymorphic item types.
 */
export function validateItemsSchema(items: unknown): asserts items is VaultItem[] {
  if (!Array.isArray(items)) {
    throw new Error('Invalid vault structure: items must be an array');
  }

  for (let i = 0; i < items.length; i++) {
    const acc = items[i] as Record<string, unknown> | null;
    if (!acc || typeof acc !== 'object') {
      throw new Error(`Invalid account #${i + 1}`);
    }
    const itemType = typeof acc.type === 'string' ? acc.type : 'totp';
    if (!VALID_VAULT_ITEM_TYPES.has(itemType)) {
      throw new Error(`Invalid item type "${itemType}" at #${i + 1}`);
    }
    if (!acc.id || typeof acc.id !== 'string') {
      throw new Error(`Incomplete account #${i + 1} (requires id, issuer, secret)`);
    }
    const noteTitle =
      acc.note_data && typeof acc.note_data === 'object'
        ? (acc.note_data as Record<string, unknown>).title
        : undefined;
    const resolvedIssuer =
      (typeof acc.issuer === 'string' && acc.issuer.trim()) ||
      (typeof acc.name === 'string' && acc.name.trim()) ||
      (typeof noteTitle === 'string' && noteTitle.trim()) ||
      (typeof acc.account === 'string' && acc.account.trim()) ||
      '';
    if (!resolvedIssuer) {
      throw new Error(`Incomplete account #${i + 1} (requires id, issuer, secret)`);
    }
    if (typeof acc.issuer !== 'string' || !acc.issuer.trim()) {
      acc.issuer = resolvedIssuer;
    }
    if (itemType === 'totp' && (!acc.secret || typeof acc.secret !== 'string')) {
      throw new Error(`Incomplete account #${i + 1} (requires id, issuer, secret)`);
    }
    if (typeof acc.secret !== 'string') {
      acc.secret = '';
    }
    if (typeof acc.account !== 'string') {
      acc.account = '';
    }
  }
}

/**
 * Merges imported accounts with existing ones, updating duplicates if modification date is newer.
 */
export function mergeVaultItems(
  existingItems: VaultItem[],
  importedItems: VaultItem[]
): VaultItem[] {
  const itemMap = new Map<string, VaultItem>();

  // Load existing items
  for (const item of existingItems) {
    itemMap.set(item.id, item);
  }

  // Merge or insert imported items
  for (const item of importedItems) {
    const existing = itemMap.get(item.id);
    if (existing) {
      const existingTime = existing.updated_at || 0;
      const importedTime = item.updated_at || 0;
      if (importedTime >= existingTime) {
        itemMap.set(item.id, item);
      }
    } else {
      itemMap.set(item.id, item);
    }
  }

  return Array.from(itemMap.values());
}

/**
 * Helper to trigger file download in browser.
 */
export function triggerFileDownload(content: string, filename: string, mimeType: string): void {
  if (typeof document === 'undefined') return;

  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
