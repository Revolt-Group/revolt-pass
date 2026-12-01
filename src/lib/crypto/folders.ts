/**
 * Zero-Knowledge Encrypted Folders Client Module (v2.5.1).
 * Folder names are encrypted client-side with AES-256-GCM under MasterKey
 * using the format `${ivBase64}:${ciphertextBase64}` before leaving the browser.
 */

import type { Folder, LocalUserConfig } from '../../types/vault.ts';

export interface EncryptedFolderRecord {
  id: string;
  user_id: string;
  encrypted_name: string;
  created_at: number;
}

interface FolderApiResponse<T> {
  success: boolean;
  data?: T;
}
import {
  AES_GCM_IV_LENGTH_BYTES,
  AES_GCM_TAG_LENGTH_BITS,
  base64ToBytes,
  bytesToBase64,
  generateIv,
} from './vault.ts';

export async function encryptFolderName(
  name: string,
  masterKey: CryptoKey
): Promise<string> {
  const iv = generateIv();
  const plaintextBytes = new TextEncoder().encode(name.trim());
  const ciphertextBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    masterKey,
    plaintextBytes as unknown as ArrayBuffer
  );

  return `${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(ciphertextBuffer))}`;
}

export async function decryptFolderName(
  encryptedName: string,
  masterKey: CryptoKey
): Promise<string> {
  const delimiterIdx = encryptedName.indexOf(':');
  if (delimiterIdx === -1) {
    throw new Error('Invalid encrypted folder name format');
  }
  const ivBytes = base64ToBytes(encryptedName.slice(0, delimiterIdx));
  const cipherBytes = base64ToBytes(encryptedName.slice(delimiterIdx + 1));

  if (ivBytes.length !== AES_GCM_IV_LENGTH_BYTES) {
    throw new Error('Invalid encrypted folder IV length');
  }

  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    masterKey,
    cipherBytes as unknown as ArrayBuffer
  );

  return new TextDecoder().decode(plainBuffer);
}

export async function decryptFolderRecords(
  records: Array<{ id: string; user_id?: string; encrypted_name: string; created_at: number }>,
  userId: string,
  masterKey: CryptoKey
): Promise<Folder[]> {
  const result: Folder[] = [];
  for (const rec of records) {
    try {
      const name = await decryptFolderName(rec.encrypted_name, masterKey);
      result.push({
        id: rec.id,
        user_id: rec.user_id || userId,
        name,
        created_at: rec.created_at,
      });
    } catch {
      // Skip undecryptable folder records
    }
  }
  return result;
}

export async function fetchRemoteFolders(
  userConfig: LocalUserConfig,
  masterKey: CryptoKey,
  apiBaseUrl = ''
): Promise<{ folders: Folder[]; rawRecords: EncryptedFolderRecord[] } | null> {
  if (!userConfig.user_id || !userConfig.session_token) return null;

  try {
    const res = await fetch(`${apiBaseUrl}/api/folders`, {
      method: 'GET',
      headers: {
        'X-User-Id': userConfig.user_id,
        'X-Session-Token': userConfig.session_token,
      },
    });
    if (!res.ok) return null;
    const json = (await res.json()) as FolderApiResponse<{ folders: EncryptedFolderRecord[] }>;
    const rawRecords = json.data?.folders || [];
    const folders = await decryptFolderRecords(rawRecords, userConfig.user_id, masterKey);
    return { folders, rawRecords };
  } catch {
    return null;
  }
}

export async function createRemoteFolder(
  userConfig: LocalUserConfig,
  name: string,
  masterKey: CryptoKey,
  apiBaseUrl = ''
): Promise<{ folder: Folder; rawRecord: EncryptedFolderRecord } | null> {
  if (!userConfig.user_id || !userConfig.session_token || !name.trim()) return null;

  const encryptedName = await encryptFolderName(name, masterKey);
  const res = await fetch(`${apiBaseUrl}/api/folders`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-User-Id': userConfig.user_id,
      'X-Session-Token': userConfig.session_token,
    },
    body: JSON.stringify({ encrypted_name: encryptedName }),
  });

  if (!res.ok) {
    throw new Error('No se pudo crear la carpeta');
  }

  const json = (await res.json()) as FolderApiResponse<{ folder: EncryptedFolderRecord }>;
  const rawRecord = json.data?.folder;
  if (!rawRecord) return null;

  return {
    folder: {
      id: rawRecord.id,
      user_id: rawRecord.user_id,
      name: name.trim(),
      created_at: rawRecord.created_at,
    },
    rawRecord,
  };
}

export async function deleteRemoteFolder(
  userConfig: LocalUserConfig,
  folderId: string,
  apiBaseUrl = ''
): Promise<boolean> {
  if (!userConfig.user_id || !userConfig.session_token) return false;

  const res = await fetch(
    `${apiBaseUrl}/api/folders/${encodeURIComponent(folderId)}`,
    {
      method: 'DELETE',
      headers: {
        'X-User-Id': userConfig.user_id,
        'X-Session-Token': userConfig.session_token,
      },
    }
  );
  return res.ok;
}
