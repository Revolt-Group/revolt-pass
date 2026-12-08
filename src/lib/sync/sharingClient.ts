/**
 * Revolt Pass - Client Orchestrator for Zero-Knowledge ECDH Item Sharing (Milestone v2.5 / ADR-014)
 *
 * Security Invariants:
 * - Decrypted shared items exist strictly in volatile RAM and are NEVER persisted in plaintext in IndexedDB.
 * - The user's ECDH P-384 private key is wrapped under MasterKey in `user_config`.
 */

import type {
  VaultItem,
  LocalUserConfig,
  SharedItemRecord,
  SharedItemPermission,
  WrappedECDHPrivateKey,
} from '../../types/vault.ts';
import type { ApiResponse } from '../../worker/types.ts';
import {
  generateUserECDHKeyPair,
  exportECDHPublicKey,
  importECDHPublicKey,
  computeECDHPublicKeyFingerprint,
  wrapECDHPrivateKey,
  unwrapECDHPrivateKey,
  encryptSharedItem,
  decryptSharedItem,
} from '../crypto/sharing.ts';
import { saveUserConfig } from '../storage/idb.ts';

export interface ActiveECDHKeyMaterial {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeySpki: string;
  fingerprint: string;
  updatedConfig: LocalUserConfig;
}

function buildAuthHeaders(userConfig: LocalUserConfig): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-User-Id': userConfig.user_id,
  };
  if (userConfig.session_token) {
    headers['X-Session-Token'] = userConfig.session_token;
  }
  return headers;
}

/**
 * Uploads the user's ECDH P-384 public key (SPKI Base64) and wrapped private key to Cloudflare D1.
 */
export async function registerECDHPublicKeyOnServer(
  userConfig: LocalUserConfig,
  publicKeySpki: string,
  wrappedPrivateKey?: WrappedECDHPrivateKey,
  apiBaseUrl = ''
): Promise<boolean> {
  if (!userConfig.user_id || !userConfig.session_token) {
    return false;
  }

  try {
    const res = await fetch(`${apiBaseUrl}/api/users/me/ecdh-key`, {
      method: 'POST',
      headers: buildAuthHeaders(userConfig),
      body: JSON.stringify({
        ecdh_public_key: publicKeySpki,
        ...(wrappedPrivateKey
          ? { wrapped_ecdh_private_key: JSON.stringify(wrappedPrivateKey) }
          : {}),
      }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

/**
 * Fetches the current user's own ECDH public key and wrapped private key from Cloudflare D1
 * so secondary devices recover the exact same P-384 identity without overwriting it.
 */
export async function fetchOwnECDHKeyFromServer(
  userConfig: LocalUserConfig,
  apiBaseUrl = ''
): Promise<{
  ecdh_public_key: string | null;
  wrapped_ecdh_private_key: WrappedECDHPrivateKey | null;
} | null> {
  if (!userConfig.user_id || !userConfig.session_token) {
    return null;
  }

  try {
    const res = await fetch(`${apiBaseUrl}/api/users/me/ecdh-key`, {
      method: 'GET',
      headers: buildAuthHeaders(userConfig),
    });
    if (!res.ok) return null;

    const json = (await res.json()) as ApiResponse<{
      ecdh_public_key: string | null;
      wrapped_ecdh_private_key: string | null;
    }>;

    if (!json.success || !json.data) return null;

    let parsedWrapped: WrappedECDHPrivateKey | null = null;
    if (json.data.wrapped_ecdh_private_key) {
      try {
        parsedWrapped = JSON.parse(json.data.wrapped_ecdh_private_key) as WrappedECDHPrivateKey;
      } catch {
        parsedWrapped = null;
      }
    }

    return {
      ecdh_public_key: json.data.ecdh_public_key,
      wrapped_ecdh_private_key: parsedWrapped,
    };
  } catch {
    return null;
  }
}

/**
 * Re-wraps the user's ECDH P-384 private key under a new MasterKey (e.g. during Argon2id KDF upgrade).
 */
export async function rewrapUserECDHKeyIfPresent(
  userConfig: LocalUserConfig,
  oldMasterKey: CryptoKey,
  newMasterKey: CryptoKey
): Promise<WrappedECDHPrivateKey | undefined> {
  if (!userConfig.wrapped_ecdh_private_key) return undefined;
  try {
    const privKey = await unwrapECDHPrivateKey(userConfig.wrapped_ecdh_private_key, oldMasterKey);
    const pubKey = userConfig.ecdh_public_key
      ? await importECDHPublicKey(userConfig.ecdh_public_key)
      : undefined;
    return await wrapECDHPrivateKey(privKey, newMasterKey, pubKey);
  } catch {
    return undefined;
  }
}

/**
 * Ensures the current user has an ECDH P-384 keypair initialized, wrapped under their MasterKey
 * in IndexedDB (`user_config`), and synchronized via Cloudflare D1 (`GET/POST /api/users/me/ecdh-key`).
 */
export async function ensureUserECDHKeys(
  userConfig: LocalUserConfig,
  masterKey: CryptoKey,
  apiBaseUrl = ''
): Promise<ActiveECDHKeyMaterial> {
  if (userConfig.wrapped_ecdh_private_key && userConfig.ecdh_public_key) {
    try {
      const privateKey = await unwrapECDHPrivateKey(
        userConfig.wrapped_ecdh_private_key,
        masterKey
      );
      const publicKey = await importECDHPublicKey(userConfig.ecdh_public_key);
      const fingerprint = await computeECDHPublicKeyFingerprint(userConfig.ecdh_public_key);

      let syncedConfig = userConfig;
      if (!userConfig.ecdh_private_synced && userConfig.session_token) {
        const synced = await registerECDHPublicKeyOnServer(
          userConfig,
          userConfig.ecdh_public_key,
          userConfig.wrapped_ecdh_private_key,
          apiBaseUrl
        );
        if (synced) {
          syncedConfig = { ...userConfig, ecdh_private_synced: true };
          try {
            await saveUserConfig(syncedConfig);
          } catch {
            // Ignore IDB errors in headless/test environments
          }
        }
      }

      return {
        publicKey,
        privateKey,
        publicKeySpki: userConfig.ecdh_public_key,
        fingerprint,
        updatedConfig: syncedConfig,
      };
    } catch {
      // Fall through to recover from server or generate a fresh keypair
    }
  }

  // Secondary device recovery: try downloading wrapped ECDH keypair from D1 first
  const remoteOwn = await fetchOwnECDHKeyFromServer(userConfig, apiBaseUrl);
  if (remoteOwn?.ecdh_public_key && remoteOwn.wrapped_ecdh_private_key) {
    try {
      const privateKey = await unwrapECDHPrivateKey(
        remoteOwn.wrapped_ecdh_private_key,
        masterKey
      );
      const publicKey = await importECDHPublicKey(remoteOwn.ecdh_public_key);
      const fingerprint = await computeECDHPublicKeyFingerprint(remoteOwn.ecdh_public_key);

      const recoveredConfig: LocalUserConfig = {
        ...userConfig,
        ecdh_public_key: remoteOwn.ecdh_public_key,
        wrapped_ecdh_private_key: remoteOwn.wrapped_ecdh_private_key,
        ecdh_private_synced: true,
      };
      try {
        await saveUserConfig(recoveredConfig);
      } catch {
        // Ignore IDB errors in headless/test environments
      }

      return {
        publicKey,
        privateKey,
        publicKeySpki: remoteOwn.ecdh_public_key,
        fingerprint,
        updatedConfig: recoveredConfig,
      };
    } catch {
      // If remote key cannot be unwrapped, fall through to generate a new pair
    }
  }

  const { publicKey, privateKey } = await generateUserECDHKeyPair();
  const publicKeySpki = await exportECDHPublicKey(publicKey);
  const wrappedPrivateKey = await wrapECDHPrivateKey(privateKey, masterKey, publicKey);
  const fingerprint = await computeECDHPublicKeyFingerprint(publicKeySpki);

  const synced = await registerECDHPublicKeyOnServer(
    userConfig,
    publicKeySpki,
    wrappedPrivateKey,
    apiBaseUrl
  );

  const updatedConfig: LocalUserConfig = {
    ...userConfig,
    ecdh_public_key: publicKeySpki,
    wrapped_ecdh_private_key: wrappedPrivateKey,
    ecdh_private_synced: synced,
  };

  try {
    await saveUserConfig(updatedConfig);
  } catch {
    // Ignore IDB errors in headless/test environments without IDB initialized
  }

  return {
    publicKey,
    privateKey,
    publicKeySpki,
    fingerprint,
    updatedConfig,
  };
}

/**
 * Retrieves a recipient's ECDH P-384 public key and computes its SHA-256 fingerprint
 * for out-of-band verification (mitigating VEC-NEW-01 Key Substitution Attack).
 */
export async function fetchRecipientPublicKey(
  userConfig: LocalUserConfig,
  recipientUsername: string,
  apiBaseUrl = ''
): Promise<{
  userId: string;
  username: string;
  publicKeySpki: string;
  publicKey: CryptoKey;
  fingerprint: string;
}> {
  const clean = recipientUsername.trim().replace(/^@/, '').toLowerCase();
  if (!clean) {
    throw new Error('Debes ingresar el nombre de usuario del destinatario');
  }

  const res = await fetch(
    `${apiBaseUrl}/api/users/${encodeURIComponent(clean)}/public-key`,
    {
      method: 'GET',
      headers: buildAuthHeaders(userConfig),
    }
  );

  const json = (await res.json()) as ApiResponse<{
    user_id: string;
    username: string;
    ecdh_public_key: string;
  }>;

  if (!res.ok || !json.success || !json.data?.ecdh_public_key) {
    throw new Error(
      json.error?.message || `No se pudo obtener la clave pública ECDH de @${clean}`
    );
  }

  const publicKeySpki = json.data.ecdh_public_key;
  const publicKey = await importECDHPublicKey(publicKeySpki);
  const fingerprint = await computeECDHPublicKeyFingerprint(publicKeySpki);

  return {
    userId: json.data.user_id,
    username: json.data.username,
    publicKeySpki,
    publicKey,
    fingerprint,
  };
}

/**
 * Encrypts a VaultItem using ECDH P-384 + HKDF-SHA256 + AES-256-GCM and sends it to the recipient.
 */
export async function shareVaultItemWithUser(params: {
  userConfig: LocalUserConfig;
  item: VaultItem;
  recipientUsername: string;
  recipientPublicKeySpki?: string;
  permissions: SharedItemPermission;
  masterKey: CryptoKey;
  apiBaseUrl?: string;
}): Promise<{
  sharedItemId: string;
  recipientUsername: string;
  permissions: SharedItemPermission;
  version: number;
  updatedConfig: LocalUserConfig;
}> {
  const {
    userConfig,
    item,
    recipientUsername,
    recipientPublicKeySpki,
    permissions,
    masterKey,
    apiBaseUrl = '',
  } = params;

  const senderKeys = await ensureUserECDHKeys(userConfig, masterKey, apiBaseUrl);

  let recipientPublicKey: CryptoKey;
  let resolvedUsername = recipientUsername.trim().replace(/^@/, '').toLowerCase();

  if (recipientPublicKeySpki) {
    recipientPublicKey = await importECDHPublicKey(recipientPublicKeySpki);
  } else {
    const recipientInfo = await fetchRecipientPublicKey(
      senderKeys.updatedConfig,
      resolvedUsername,
      apiBaseUrl
    );
    recipientPublicKey = recipientInfo.publicKey;
    resolvedUsername = recipientInfo.username;
  }

  const pkg = await encryptSharedItem(
    item,
    senderKeys.privateKey,
    recipientPublicKey,
    masterKey
  );

  const res = await fetch(`${apiBaseUrl}/api/shared-items`, {
    method: 'POST',
    headers: buildAuthHeaders(senderKeys.updatedConfig),
    body: JSON.stringify({
      recipient_username: resolvedUsername,
      source_item_id: pkg.source_item_id,
      encrypted_item: pkg.encrypted_item,
      item_iv: pkg.item_iv,
      encrypted_item_key: pkg.encrypted_item_key,
      key_iv: pkg.key_iv,
      permissions,
    }),
  });

  const json = (await res.json()) as ApiResponse<{
    shared_item_id: string;
    recipient_username: string;
    permissions: SharedItemPermission;
    version: number;
  }>;

  if (!res.ok || !json.success || !json.data) {
    throw new Error(json.error?.message || 'Error al compartir el ítem');
  }

  return {
    sharedItemId: json.data.shared_item_id,
    recipientUsername: json.data.recipient_username,
    permissions: json.data.permissions,
    version: json.data.version,
    updatedConfig: senderKeys.updatedConfig,
  };
}

/**
 * Fetches and decrypts all active shared items received by the current user in volatile RAM.
 * Never persists decrypted shared items to IndexedDB.
 */
export async function fetchReceivedSharedItems(
  userConfig: LocalUserConfig,
  masterKey: CryptoKey,
  apiBaseUrl = ''
): Promise<{
  records: SharedItemRecord[];
  decryptedItems: VaultItem[];
  updatedConfig: LocalUserConfig;
}> {
  if (!userConfig.user_id || !userConfig.session_token) {
    return { records: [], decryptedItems: [], updatedConfig: userConfig };
  }

  const recipientKeys = await ensureUserECDHKeys(userConfig, masterKey, apiBaseUrl);

  const res = await fetch(`${apiBaseUrl}/api/shared-items`, {
    method: 'GET',
    headers: buildAuthHeaders(recipientKeys.updatedConfig),
  });

  if (!res.ok) {
    return { records: [], decryptedItems: [], updatedConfig: recipientKeys.updatedConfig };
  }

  const json = (await res.json()) as ApiResponse<{ received: SharedItemRecord[] }>;
  const records = json.data?.received || [];
  const decryptedItems: VaultItem[] = [];
  const publicKeyCache = new Map<string, CryptoKey>();

  for (const record of records) {
    try {
      let senderPublicKey = publicKeyCache.get(record.owner_username);
      if (!senderPublicKey) {
        if (record.owner_ecdh_public_key) {
          senderPublicKey = await importECDHPublicKey(record.owner_ecdh_public_key);
        } else {
          const info = await fetchRecipientPublicKey(
            recipientKeys.updatedConfig,
            record.owner_username,
            apiBaseUrl
          );
          senderPublicKey = info.publicKey;
        }
        publicKeyCache.set(record.owner_username, senderPublicKey);
      }

      const decrypted = await decryptSharedItem(
        record,
        recipientKeys.privateKey,
        senderPublicKey
      );
      decryptedItems.push(decrypted);
    } catch {
      // Skip items whose sender public key is invalid or tampered with
    }
  }

  return {
    records,
    decryptedItems,
    updatedConfig: recipientKeys.updatedConfig,
  };
}

/**
 * Fetches the list of active shared items sent by the current user (owner).
 */
export async function fetchSentSharedItems(
  userConfig: LocalUserConfig,
  apiBaseUrl = ''
): Promise<SharedItemRecord[]> {
  if (!userConfig.user_id || !userConfig.session_token) {
    return [];
  }

  const res = await fetch(`${apiBaseUrl}/api/shared-items/sent`, {
    method: 'GET',
    headers: buildAuthHeaders(userConfig),
  });

  if (!res.ok) {
    return [];
  }

  const json = (await res.json()) as ApiResponse<{ sent: SharedItemRecord[] }>;
  return json.data?.sent || [];
}

/**
 * Revokes a shared item as the owner (`DELETE /api/shared-items/:id`).
 */
export async function revokeSharedItem(
  userConfig: LocalUserConfig,
  sharedItemId: string,
  apiBaseUrl = ''
): Promise<void> {
  const res = await fetch(
    `${apiBaseUrl}/api/shared-items/${encodeURIComponent(sharedItemId)}`,
    {
      method: 'DELETE',
      headers: buildAuthHeaders(userConfig),
    }
  );

  if (!res.ok) {
    const json = (await res.json().catch(() => null)) as ApiResponse | null;
    throw new Error(json?.error?.message || 'No se pudo revocar el acceso compartido');
  }
}

/**
 * Rejects a received shared item as the recipient (`DELETE /api/shared-items/:id?action=reject`).
 */
export async function rejectSharedItem(
  userConfig: LocalUserConfig,
  sharedItemId: string,
  apiBaseUrl = ''
): Promise<void> {
  const res = await fetch(
    `${apiBaseUrl}/api/shared-items/${encodeURIComponent(sharedItemId)}?action=reject`,
    {
      method: 'DELETE',
      headers: buildAuthHeaders(userConfig),
    }
  );

  if (!res.ok) {
    const json = (await res.json().catch(() => null)) as ApiResponse | null;
    throw new Error(json?.error?.message || 'No se pudo rechazar el ítem compartido');
  }
}

/**
 * Updates an existing shared item (`PUT /api/shared-items/:id`) when the owner or a writable
 * recipient (`permissions === 'write'`) modifies it.
 */
export async function updateSharedVaultItem(params: {
  userConfig: LocalUserConfig;
  sharedItemId: string;
  updatedItem: VaultItem;
  otherPartyUsername: string;
  otherPartyPublicKeySpki?: string;
  permissions?: SharedItemPermission;
  masterKey: CryptoKey;
  apiBaseUrl?: string;
}): Promise<{ version: number }> {
  const {
    userConfig,
    sharedItemId,
    updatedItem,
    otherPartyUsername,
    otherPartyPublicKeySpki,
    permissions,
    masterKey,
    apiBaseUrl = '',
  } = params;

  const ownKeys = await ensureUserECDHKeys(userConfig, masterKey, apiBaseUrl);
  let otherPublicKey: CryptoKey;

  if (otherPartyPublicKeySpki) {
    otherPublicKey = await importECDHPublicKey(otherPartyPublicKeySpki);
  } else {
    const info = await fetchRecipientPublicKey(
      ownKeys.updatedConfig,
      otherPartyUsername,
      apiBaseUrl
    );
    otherPublicKey = info.publicKey;
  }

  const pkg = await encryptSharedItem(
    updatedItem,
    ownKeys.privateKey,
    otherPublicKey,
    masterKey
  );

  const res = await fetch(
    `${apiBaseUrl}/api/shared-items/${encodeURIComponent(sharedItemId)}`,
    {
      method: 'PUT',
      headers: buildAuthHeaders(ownKeys.updatedConfig),
      body: JSON.stringify({
        encrypted_item: pkg.encrypted_item,
        item_iv: pkg.item_iv,
        encrypted_item_key: pkg.encrypted_item_key,
        key_iv: pkg.key_iv,
        permissions,
      }),
    }
  );

  const json = (await res.json()) as ApiResponse<{
    shared_item_id: string;
    version: number;
  }>;

  if (!res.ok || !json.success || !json.data) {
    throw new Error(json.error?.message || 'No se pudo actualizar el ítem compartido');
  }

  return { version: json.data.version };
}

/**
 * Updates only the permission ('read' | 'write') of an active shared item as its owner.
 */
export async function updateSharedItemPermissions(
  userConfig: LocalUserConfig,
  sharedItemId: string,
  permissions: SharedItemPermission,
  apiBaseUrl = ''
): Promise<{ version: number; permissions: SharedItemPermission }> {
  const res = await fetch(
    `${apiBaseUrl}/api/shared-items/${encodeURIComponent(sharedItemId)}`,
    {
      method: 'PUT',
      headers: buildAuthHeaders(userConfig),
      body: JSON.stringify({ permissions }),
    }
  );

  const json = (await res.json().catch(() => null)) as ApiResponse<{
    shared_item_id: string;
    version: number;
    permissions: SharedItemPermission;
  }> | null;

  if (!res.ok || !json?.success || !json.data) {
    throw new Error(json?.error?.message || 'No se pudieron actualizar los permisos del ítem compartido');
  }

  return { version: json.data.version, permissions: json.data.permissions };
}
