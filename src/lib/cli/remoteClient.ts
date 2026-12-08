/**
 * Zero-Knowledge Remote API Client for `rpctl` CLI (Milestone v2.6.0 / ADR-021).
 * Reuses the exact ADR-020 HKDF-SHA256 authentication verifier, AES-256-GCM vault encryption,
 * ECDH P-384 item sharing (ADR-014), encrypted E2EE folders, and 3-way reconciliation
 * against the existing Cloudflare Worker API with zero backend duplication.
 */

import { APP_VERSION } from '../../constants/version.ts';
import {
  deriveAuthKey,
  deriveMasterKeyDirect,
  type KdfAlgorithm,
} from '../crypto/kdfCore.ts';
import {
  base64ToBytes,
  decryptVault,
  encryptVault,
} from '../crypto/vault.ts';
import {
  computeECDHPublicKeyFingerprint,
  decryptSharedItem,
  encryptSharedItem,
  exportECDHPublicKey,
  generateUserECDHKeyPair,
  importECDHPublicKey,
  unwrapECDHPrivateKey,
  wrapECDHPrivateKey,
} from '../crypto/sharing.ts';
import { decryptFolderRecords } from '../crypto/folders.ts';
import { isSafeAutofillOrigin } from '../extension/domainMatcher.ts';
import { reconcileVaultItems } from '../sync/reconcileItems.ts';
import type {
  Folder,
  SharedItemPermission,
  SharedItemRecord,
  SyncStatus,
  VaultItem,
  WrappedECDHPrivateKey,
} from '../../types/vault.ts';

export type CliFetchFn = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const MAX_TIME_DRIFT_MS = 24 * 60 * 60 * 1000;

/**
 * Encrypted local CLI cache persisted on disk (`~/.revolt-pass/cli-vault.json`, 0o600).
 * NEVER stores MasterKey, auth_key, session_token, or plaintext secrets.
 */
export interface EncryptedCliVaultCache {
  schema_version: 1;
  instance_url: string;
  user_id: string;
  username: string;
  kdf_salt: string;
  kdf_algorithm: KdfAlgorithm;
  encrypted_blob: string;
  iv: string;
  version: number;
  updated_at: number;
  sync_status: SyncStatus;
  time_drift_offset_ms: number;
  ecdh_public_key?: string;
  wrapped_ecdh_private_key?: WrappedECDHPrivateKey;
  cached_folders?: Array<{ id: string; encrypted_name: string; created_at: number }>;
}

export function normalizeInstanceUrl(rawUrl: string): string {
  const cleaned = rawUrl.trim().replace(/\/+$/, '');
  if (!isSafeAutofillOrigin(cleaned)) {
    throw new Error(
      `Insecure instance URL "${rawUrl}". Revolt Pass CLI requires HTTPS (or http://localhost / http://127.0.0.1 for local development).`
    );
  }
  return cleaned;
}

export function buildCliUserAgent(platformLabel = 'Node'): string {
  return `RevoltPass-CLI/${APP_VERSION} (${platformLabel})`;
}

/**
 * Measures clock drift against `GET /api/time` with ±24h anomaly guard.
 */
export async function fetchServerTimeDriftMs(
  instanceUrl: string,
  fetchImpl: CliFetchFn = globalThis.fetch.bind(globalThis),
  userAgent = buildCliUserAgent()
): Promise<number> {
  try {
    const startMs = Date.now();
    const res = await fetchImpl(`${instanceUrl}/api/time`, {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'User-Agent': userAgent,
      },
    });
    if (!res.ok) return 0;
    const endMs = Date.now();
    const json = (await res.json()) as {
      success?: boolean;
      data?: { server_time_utc?: number };
    };
    const serverTime = json.data?.server_time_utc;
    if (typeof serverTime !== 'number') return 0;

    const rttHalf = Math.round((endMs - startMs) / 2);
    const drift = serverTime - (endMs - rttHalf);
    if (Math.abs(drift) > MAX_TIME_DRIFT_MS) {
      return 0;
    }
    return drift;
  } catch {
    return 0;
  }
}

export interface AuthenticateCliOptions {
  instanceUrl: string;
  username: string;
  masterPassword: string;
  deviceName?: string;
  platformLabel?: string;
  fetchImpl?: CliFetchFn;
}

export interface AuthenticateCliResult {
  cache: EncryptedCliVaultCache;
  masterKey: CryptoKey;
  sessionToken: string;
  items: VaultItem[];
  folders: Folder[];
}

/**
 * Full ADR-020 Zero-Knowledge CLI login & unlock flow:
 * 1. Validates HTTPS origin & fetches `/api/time` + `/api/auth/salt`
 * 2. Derives MasterKey (Argon2id/PBKDF2) + HKDF-SHA256 `auth_key` locally
 * 3. Authenticates via `POST /api/auth/session` (never transmitting MasterKey or password)
 * 4. Downloads encrypted vault (`GET /api/vault`) and verifies local AES-256-GCM decryption
 * 5. Enrolls legacy `auth_verifier_hash` after successful local decryption if needed
 * 6. Pulls encrypted folders and wrapped ECDH P-384 key metadata
 */
export async function authenticateCliVault(
  options: AuthenticateCliOptions
): Promise<AuthenticateCliResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const instanceUrl = normalizeInstanceUrl(options.instanceUrl);
  const cleanUsername = options.username.trim();
  if (!cleanUsername) {
    throw new Error('Username is required.');
  }

  const userAgent = buildCliUserAgent(options.platformLabel);
  const deviceName = options.deviceName || `${options.platformLabel || 'CLI'} · rpctl CLI`;

  const [timeDriftOffsetMs, saltRes] = await Promise.all([
    fetchServerTimeDriftMs(instanceUrl, fetchImpl, userAgent),
    fetchImpl(`${instanceUrl}/api/auth/salt?username=${encodeURIComponent(cleanUsername)}`, {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'User-Agent': userAgent,
      },
    }),
  ]);

  if (!saltRes.ok) {
    throw new Error(`Account "${cleanUsername}" not found or unreachable (HTTP ${saltRes.status}).`);
  }

  const saltJson = (await saltRes.json()) as {
    success?: boolean;
    data?: {
      user_id?: string;
      kdf_salt?: string;
      kdf_algorithm?: KdfAlgorithm;
    };
  };

  const userId = saltJson.data?.user_id;
  const kdfSalt = saltJson.data?.kdf_salt;
  const kdfAlgorithm: KdfAlgorithm = saltJson.data?.kdf_algorithm === 'argon2id' ? 'argon2id' : 'pbkdf2';

  if (!userId || !kdfSalt) {
    throw new Error('Incomplete KDF parameters returned by server.');
  }

  const masterKey = await deriveMasterKeyDirect(
    options.masterPassword,
    base64ToBytes(kdfSalt),
    {
      algorithm: kdfAlgorithm,
      iterations: kdfAlgorithm === 'argon2id' ? 3 : 600_000,
    },
    true
  );

  const authKey = await deriveAuthKey(masterKey);

  const sessionRes = await fetchImpl(`${instanceUrl}/api/auth/session`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': userAgent,
    },
    body: JSON.stringify({
      user_id: userId,
      auth_key: authKey,
      device_name: deviceName,
    }),
  });

  if (!sessionRes.ok) {
    throw new Error(`Authentication rejected by server (HTTP ${sessionRes.status}). Verify master password.`);
  }

  const sessionJson = (await sessionRes.json()) as {
    success?: boolean;
    data?: {
      session_token?: string;
      verifier_enrolled?: boolean;
    };
  };

  let sessionToken = sessionJson.data?.session_token;
  if (!sessionToken) {
    throw new Error('Server did not return a session token.');
  }

  const vaultRes = await fetchImpl(`${instanceUrl}/api/vault`, {
    method: 'GET',
    headers: {
      'Accept': 'application/json',
      'X-User-Id': userId,
      'X-Session-Token': sessionToken,
      'User-Agent': userAgent,
    },
  });

  if (!vaultRes.ok) {
    throw new Error(`Failed to fetch encrypted vault (HTTP ${vaultRes.status}).`);
  }

  const rotatedToken = vaultRes.headers?.get?.('X-New-Session-Token');
  if (rotatedToken) {
    sessionToken = rotatedToken;
  }

  const vaultJson = (await vaultRes.json()) as {
    success?: boolean;
    data?: {
      encrypted_blob?: string;
      iv?: string;
      version?: number;
      updated_at?: number;
    };
  };

  const encryptedBlob = vaultJson.data?.encrypted_blob;
  const iv = vaultJson.data?.iv;
  const version = vaultJson.data?.version ?? 1;
  const updatedAt = vaultJson.data?.updated_at ?? Math.floor(Date.now() / 1000);

  if (!encryptedBlob || !iv) {
    throw new Error('Vault response missing encrypted payload.');
  }

  // Cryptographically verify masterKey by decrypting vault locally
  const items = await decryptVault(encryptedBlob, iv, masterKey);

  // Enroll ZK verifier for legacy accounts only AFTER successful local decryption (ADR-020)
  if (sessionJson.data?.verifier_enrolled === false) {
    await fetchImpl(`${instanceUrl}/api/auth/session`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': userAgent,
      },
      body: JSON.stringify({
        user_id: userId,
        session_token: sessionToken,
        auth_key: authKey,
        enroll_verifier: true,
      }),
    }).catch(() => undefined);
  }

  // Fetch encrypted folders and ECDH key metadata (best-effort)
  const [foldersData, ecdhData] = await Promise.all([
    fetchCliFoldersRaw(instanceUrl, userId, sessionToken, masterKey, fetchImpl, userAgent),
    fetchOwnEcdhMetadata(instanceUrl, userId, sessionToken, fetchImpl, userAgent),
  ]);

  const cache: EncryptedCliVaultCache = {
    schema_version: 1,
    instance_url: instanceUrl,
    user_id: userId,
    username: cleanUsername,
    kdf_salt: kdfSalt,
    kdf_algorithm: kdfAlgorithm,
    encrypted_blob: encryptedBlob,
    iv,
    version,
    updated_at: updatedAt,
    sync_status: 'synced',
    time_drift_offset_ms: timeDriftOffsetMs,
    ecdh_public_key: ecdhData?.ecdh_public_key,
    wrapped_ecdh_private_key: ecdhData?.wrapped_ecdh_private_key,
    cached_folders: foldersData.rawRecords,
  };

  return {
    cache,
    masterKey,
    sessionToken,
    items,
    folders: foldersData.folders,
  };
}

async function fetchCliFoldersRaw(
  instanceUrl: string,
  userId: string,
  sessionToken: string,
  masterKey: CryptoKey,
  fetchImpl: CliFetchFn,
  userAgent: string
): Promise<{ folders: Folder[]; rawRecords: Array<{ id: string; encrypted_name: string; created_at: number }> }> {
  try {
    const res = await fetchImpl(`${instanceUrl}/api/folders`, {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
        'User-Agent': userAgent,
      },
    });
    if (!res.ok) return { folders: [], rawRecords: [] };
    const json = (await res.json()) as {
      success?: boolean;
      data?: { folders?: Array<{ id: string; user_id?: string; encrypted_name: string; created_at: number }> };
    };
    const raw = (json.data?.folders || []).map((f) => ({
      id: f.id,
      encrypted_name: f.encrypted_name,
      created_at: f.created_at,
    }));
    const folders = await decryptFolderRecords(raw, userId, masterKey);
    return { folders, rawRecords: raw };
  } catch {
    return { folders: [], rawRecords: [] };
  }
}

async function fetchOwnEcdhMetadata(
  instanceUrl: string,
  userId: string,
  sessionToken: string,
  fetchImpl: CliFetchFn,
  userAgent: string
): Promise<{ ecdh_public_key?: string; wrapped_ecdh_private_key?: WrappedECDHPrivateKey } | null> {
  try {
    const res = await fetchImpl(`${instanceUrl}/api/users/me/ecdh-key`, {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
        'User-Agent': userAgent,
      },
    });
    if (!res.ok) return null;
    const json = (await res.json()) as {
      success?: boolean;
      data?: {
        ecdh_public_key?: string | null;
        wrapped_ecdh_private_key?: string | null;
      };
    };
    let wrappedPrivate: WrappedECDHPrivateKey | undefined;
    if (json.data?.wrapped_ecdh_private_key) {
      try {
        wrappedPrivate = JSON.parse(json.data.wrapped_ecdh_private_key) as WrappedECDHPrivateKey;
      } catch {
        wrappedPrivate = undefined;
      }
    }
    return {
      ecdh_public_key: json.data?.ecdh_public_key || undefined,
      wrapped_ecdh_private_key: wrappedPrivate,
    };
  } catch {
    return null;
  }
}

export interface SyncCliVaultOptions {
  cache: EncryptedCliVaultCache;
  masterKey: CryptoKey;
  sessionToken: string;
  platformLabel?: string;
  fetchImpl?: CliFetchFn;
}

export interface SyncCliVaultResult {
  cache: EncryptedCliVaultCache;
  sessionToken: string;
  items: VaultItem[];
  folders: Folder[];
  action: 'up_to_date' | 'pulled' | 'pushed' | 'merged_and_pushed';
}

/**
 * Bidirectional Zero-Knowledge synchronization with Cloudflare D1.
 * Handles ETag `304 Not Modified`, sliding `X-New-Session-Token` rotation,
 * 3-way reconciliation via `reconcileVaultItems`, and OCC `PUT /api/vault`.
 */
export async function syncCliVault(
  options: SyncCliVaultOptions
): Promise<SyncCliVaultResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const instanceUrl = normalizeInstanceUrl(options.cache.instance_url);
  const userAgent = buildCliUserAgent(options.platformLabel);

  let sessionToken = options.sessionToken;
  const localItems = await decryptVault(options.cache.encrypted_blob, options.cache.iv, options.masterKey);
  const isDirty = options.cache.sync_status === 'dirty';

  const timeDriftOffsetMs = await fetchServerTimeDriftMs(instanceUrl, fetchImpl, userAgent);

  const pullHeaders: Record<string, string> = {
    'Accept': 'application/json',
    'X-User-Id': options.cache.user_id,
    'X-Session-Token': sessionToken,
    'User-Agent': userAgent,
  };
  if (!isDirty && options.cache.version > 0) {
    pullHeaders['If-None-Match'] = `"v${options.cache.version}"`;
  }

  const pullRes = await fetchImpl(`${instanceUrl}/api/vault`, {
    method: 'GET',
    headers: pullHeaders,
  });

  if (pullRes.status === 401) {
    throw new Error('CLI session expired or revoked. Run "rpctl unlock" to re-authenticate.');
  }

  const rotatedOnPull = pullRes.headers?.get?.('X-New-Session-Token');
  if (rotatedOnPull) {
    sessionToken = rotatedOnPull;
  }

  let nextEncryptedBlob = options.cache.encrypted_blob;
  let nextIv = options.cache.iv;
  let nextVersion = options.cache.version;
  let nextUpdatedAt = options.cache.updated_at;
  let finalItems = localItems;
  let action: SyncCliVaultResult['action'] = 'up_to_date';

  if (pullRes.status === 304) {
    action = 'up_to_date';
  } else if (!pullRes.ok) {
    throw new Error(`Vault sync pull failed (HTTP ${pullRes.status}).`);
  } else {
    const pullJson = (await pullRes.json()) as {
      success?: boolean;
      data?: {
        encrypted_blob?: string;
        iv?: string;
        version?: number;
        updated_at?: number;
      };
    };

    const remoteBlob = pullJson.data?.encrypted_blob;
    const remoteIv = pullJson.data?.iv;
    const remoteVersion = pullJson.data?.version ?? options.cache.version;
    const remoteUpdatedAt = pullJson.data?.updated_at ?? Math.floor(Date.now() / 1000);

    if (!remoteBlob || !remoteIv) {
      throw new Error('Remote vault payload missing encrypted data.');
    }

    const remoteItems = await decryptVault(remoteBlob, remoteIv, options.masterKey);

    if (!isDirty) {
      finalItems = remoteItems;
      nextEncryptedBlob = remoteBlob;
      nextIv = remoteIv;
      nextVersion = remoteVersion;
      nextUpdatedAt = remoteUpdatedAt;
      action = remoteVersion !== options.cache.version ? 'pulled' : 'up_to_date';
    } else {
      const mergedItems = reconcileVaultItems(localItems, remoteItems);
      const pushVersion = remoteVersion + 1;
      const encrypted = await encryptVault(mergedItems, options.masterKey, pushVersion);

      const pushRes = await fetchImpl(`${instanceUrl}/api/vault`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': options.cache.user_id,
          'X-Session-Token': sessionToken,
          'User-Agent': userAgent,
        },
        body: JSON.stringify({
          encrypted_blob: encrypted.encryptedBlob,
          iv: encrypted.iv,
          version: pushVersion,
        }),
      });

      if (!pushRes.ok) {
        throw new Error(`Vault sync push failed (HTTP ${pushRes.status}).`);
      }

      const rotatedOnPush = pushRes.headers?.get?.('X-New-Session-Token');
      if (rotatedOnPush) {
        sessionToken = rotatedOnPush;
      }

      finalItems = mergedItems;
      nextEncryptedBlob = encrypted.encryptedBlob;
      nextIv = encrypted.iv;
      nextVersion = pushVersion;
      nextUpdatedAt = encrypted.updatedAt;
      action = remoteVersion > options.cache.version ? 'merged_and_pushed' : 'pushed';
    }
  }

  const foldersData = await fetchCliFoldersRaw(
    instanceUrl,
    options.cache.user_id,
    sessionToken,
    options.masterKey,
    fetchImpl,
    userAgent
  );

  const updatedCache: EncryptedCliVaultCache = {
    ...options.cache,
    encrypted_blob: nextEncryptedBlob,
    iv: nextIv,
    version: nextVersion,
    updated_at: nextUpdatedAt,
    sync_status: 'synced',
    time_drift_offset_ms: timeDriftOffsetMs,
    cached_folders: foldersData.rawRecords,
  };

  return {
    cache: updatedCache,
    sessionToken,
    items: finalItems,
    folders: foldersData.folders,
    action,
  };
}

/**
 * Fetches and decrypts items shared WITH the current user strictly in volatile RAM (ADR-014).
 */
export async function fetchCliReceivedSharedItems(
  cache: EncryptedCliVaultCache,
  masterKey: CryptoKey,
  sessionToken: string,
  fetchImpl: CliFetchFn = globalThis.fetch.bind(globalThis),
  platformLabel?: string
): Promise<VaultItem[]> {
  const instanceUrl = normalizeInstanceUrl(cache.instance_url);
  const userAgent = buildCliUserAgent(platformLabel);

  let wrappedPrivate = cache.wrapped_ecdh_private_key;
  if (!wrappedPrivate) {
    const ecdhMeta = await fetchOwnEcdhMetadata(
      instanceUrl,
      cache.user_id,
      sessionToken,
      fetchImpl,
      userAgent
    );
    wrappedPrivate = ecdhMeta?.wrapped_ecdh_private_key;
  }

  if (!wrappedPrivate) {
    return [];
  }

  const ownPrivateKey = await unwrapECDHPrivateKey(wrappedPrivate, masterKey);
  const res = await fetchImpl(`${instanceUrl}/api/shared-items`, {
    method: 'GET',
    headers: {
      'Accept': 'application/json',
      'X-User-Id': cache.user_id,
      'X-Session-Token': sessionToken,
      'User-Agent': userAgent,
    },
  });

  if (!res.ok) return [];
  const json = (await res.json()) as {
    success?: boolean;
    data?: { received?: SharedItemRecord[] };
  };

  const records = json.data?.received || [];
  const decrypted: VaultItem[] = [];

  for (const record of records) {
    if (!record.owner_ecdh_public_key) continue;
    try {
      const senderPubKey = await importECDHPublicKey(record.owner_ecdh_public_key);
      const item = await decryptSharedItem(record, ownPrivateKey, senderPubKey);
      decrypted.push(item);
    } catch {
      // Skip items failing GCM tag or key agreement verification
    }
  }

  return decrypted;
}

export interface ShareCliItemOptions {
  cache: EncryptedCliVaultCache;
  masterKey: CryptoKey;
  sessionToken: string;
  item: VaultItem;
  recipientUsername: string;
  permissions: SharedItemPermission;
  expectedFingerprint?: string;
  platformLabel?: string;
  fetchImpl?: CliFetchFn;
}

export interface ShareCliItemResult {
  sharedItemId: string;
  recipientUsername: string;
  recipientFingerprint: string;
  permissions: SharedItemPermission;
  version: number;
  updatedCache: EncryptedCliVaultCache;
}

/**
 * Shares a VaultItem end-to-end encrypted with another Revolt Pass user via ECDH P-384 (ADR-014).
 */
export async function shareCliVaultItem(
  options: ShareCliItemOptions
): Promise<ShareCliItemResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const instanceUrl = normalizeInstanceUrl(options.cache.instance_url);
  const userAgent = buildCliUserAgent(options.platformLabel);
  const cleanRecipient = options.recipientUsername.trim().replace(/^@/, '').toLowerCase();

  if (!cleanRecipient) {
    throw new Error('Recipient username is required (e.g. --to alice).');
  }

  let updatedCache = { ...options.cache };
  let wrappedPrivate = updatedCache.wrapped_ecdh_private_key;

  if (!wrappedPrivate) {
    const serverEcdh = await fetchOwnEcdhMetadata(
      instanceUrl,
      updatedCache.user_id,
      options.sessionToken,
      fetchImpl,
      userAgent
    );
    if (serverEcdh?.wrapped_ecdh_private_key) {
      wrappedPrivate = serverEcdh.wrapped_ecdh_private_key;
      updatedCache = {
        ...updatedCache,
        ecdh_public_key: serverEcdh.ecdh_public_key,
        wrapped_ecdh_private_key: wrappedPrivate,
      };
    }
  }

  let senderPrivateKey: CryptoKey;

  if (wrappedPrivate) {
    senderPrivateKey = await unwrapECDHPrivateKey(wrappedPrivate, options.masterKey);
  } else {
    // First-time ECDH P-384 keypair generation & wrapped upload
    const keyPair = await generateUserECDHKeyPair();
    const publicKeySpki = await exportECDHPublicKey(keyPair.publicKey);
    const wrapped = await wrapECDHPrivateKey(keyPair.privateKey, options.masterKey, keyPair.publicKey);

    const regRes = await fetchImpl(`${instanceUrl}/api/users/me/ecdh-key`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': updatedCache.user_id,
        'X-Session-Token': options.sessionToken,
        'User-Agent': userAgent,
      },
      body: JSON.stringify({
        ecdh_public_key: publicKeySpki,
        wrapped_ecdh_private_key: JSON.stringify(wrapped),
      }),
    });

    if (!regRes.ok) {
      throw new Error(`Failed to register sender ECDH P-384 key (HTTP ${regRes.status}).`);
    }

    senderPrivateKey = keyPair.privateKey;
    updatedCache = {
      ...updatedCache,
      ecdh_public_key: publicKeySpki,
      wrapped_ecdh_private_key: wrapped,
    };
  }

  // Fetch recipient public key
  const pubRes = await fetchImpl(
    `${instanceUrl}/api/users/${encodeURIComponent(cleanRecipient)}/public-key`,
    {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'X-User-Id': updatedCache.user_id,
        'X-Session-Token': options.sessionToken,
        'User-Agent': userAgent,
      },
    }
  );

  if (!pubRes.ok) {
    throw new Error(`Could not retrieve ECDH public key for "@${cleanRecipient}" (HTTP ${pubRes.status}).`);
  }

  const pubJson = (await pubRes.json()) as {
    success?: boolean;
    data?: {
      username?: string;
      ecdh_public_key?: string;
    };
  };

  const recipientPubSpki = pubJson.data?.ecdh_public_key;
  if (!recipientPubSpki) {
    throw new Error(`User "@${cleanRecipient}" does not have an ECDH P-384 public key registered.`);
  }

  const recipientPublicKey = await importECDHPublicKey(recipientPubSpki);
  const recipientFingerprint = await computeECDHPublicKeyFingerprint(recipientPubSpki);

  if (options.expectedFingerprint) {
    const normExpected = options.expectedFingerprint.replace(/[^0-9a-fA-F]/g, '').toLowerCase();
    const normActual = recipientFingerprint.replace(/[^0-9a-fA-F]/g, '').toLowerCase();
    if (!normExpected || normExpected !== normActual) {
      throw new Error(
        `Recipient ECDH fingerprint mismatch! Expected "${options.expectedFingerprint}", got "${recipientFingerprint}". Aborting share.`
      );
    }
  }

  const sharedPkg = await encryptSharedItem(
    options.item,
    senderPrivateKey,
    recipientPublicKey,
    options.masterKey
  );

  const postRes = await fetchImpl(`${instanceUrl}/api/shared-items`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-User-Id': updatedCache.user_id,
      'X-Session-Token': options.sessionToken,
      'User-Agent': userAgent,
    },
    body: JSON.stringify({
      recipient_username: cleanRecipient,
      source_item_id: sharedPkg.source_item_id,
      encrypted_item: sharedPkg.encrypted_item,
      item_iv: sharedPkg.item_iv,
      encrypted_item_key: sharedPkg.encrypted_item_key,
      key_iv: sharedPkg.key_iv,
      permissions: options.permissions,
    }),
  });

  if (!postRes.ok) {
    throw new Error(`Failed to share item with "@${cleanRecipient}" (HTTP ${postRes.status}).`);
  }

  const postJson = (await postRes.json()) as {
    success?: boolean;
    data?: {
      shared_item_id?: string;
      recipient_username?: string;
      permissions?: SharedItemPermission;
      version?: number;
    };
  };

  return {
    sharedItemId: postJson.data?.shared_item_id || 'unknown',
    recipientUsername: postJson.data?.recipient_username || cleanRecipient,
    recipientFingerprint,
    permissions: postJson.data?.permissions || options.permissions,
    version: postJson.data?.version ?? 1,
    updatedCache,
  };
}

/**
 * Revokes the current CLI session remotely via `DELETE /api/sessions/:id` (best-effort lookup).
 */
export async function revokeCurrentCliSession(
  instanceUrl: string,
  userId: string,
  sessionToken: string,
  fetchImpl: CliFetchFn = globalThis.fetch.bind(globalThis),
  platformLabel?: string
): Promise<boolean> {
  try {
    const cleanUrl = normalizeInstanceUrl(instanceUrl);
    const userAgent = buildCliUserAgent(platformLabel);

    const listRes = await fetchImpl(`${cleanUrl}/api/sessions`, {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
        'User-Agent': userAgent,
      },
    });
    if (!listRes.ok) return false;

    const listJson = (await listRes.json()) as {
      success?: boolean;
      data?: { sessions?: Array<{ id: string; is_current?: boolean }> };
    };
    const current = listJson.data?.sessions?.find((s) => s.is_current);
    if (!current) return false;

    const delRes = await fetchImpl(
      `${cleanUrl}/api/sessions/${encodeURIComponent(current.id)}`,
      {
        method: 'DELETE',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
          'User-Agent': userAgent,
        },
      }
    );
    return delRes.ok;
  } catch {
    return false;
  }
}
