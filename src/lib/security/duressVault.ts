/**
 * Revolt Pass - Duress Password & Plausible Deniability Decoy Vault (Milestone v2.4 / ADR-019)
 *
 * Implements a mathematically indistinguishable decoy vault for extreme physical coercion
 * or forced device inspection scenarios:
 *
 * 1. Fixed-Size Chaff / Envelope Indistinguishability (IND-CPA / IND-CCA2):
 *    - Every envelope is padded to an exact constant plaintext size (`DURESS_PADDED_PLAINTEXT_BYTES = 16384`)
 *      before AES-256-GCM encryption, producing an exact 16,400-byte ciphertext (16,384 + 16-byte GCM tag).
 *    - When a user has NOT configured a Duress Password, `generateChaffDuressEnvelope()` creates an
 *      identical 16,400-byte AES-256-GCM ciphertext encrypted under a discarded CSPRNG key.
 *    - Consequently, an adversary inspecting storage or D1 snapshots cannot mathematically determine
 *      whether a second (duress) vault exists or if the slot holds unconfigured random chaff.
 *
 * 2. Silent Coercion Audit (`triggerSilentDuressAuditAlert`):
 *    - Discreetly dispatches a background signal when the decoy vault is unlocked without altering
 *      any visual element, timing, or status badge in the UI.
 */

import type { VaultItem } from '../../types/vault.ts';
import {
  deriveMasterKeyDirect,
  generateSalt,
  type KdfAlgorithm,
} from '../crypto/kdfCore.ts';
import {
  AES_GCM_IV_LENGTH_BYTES,
  AES_GCM_TAG_LENGTH_BITS,
  base64ToBytes,
  bytesToBase64,
  generateIv,
  normalizeVaultItem,
} from '../crypto/vault.ts';

export const DURESS_STORAGE_KEY = 'revolt_vault_slot_b_v1';
export const DURESS_PADDED_PLAINTEXT_BYTES = 16384; // Exact 16 KiB constant-size plaintext
export const DURESS_EXPECTED_CIPHERTEXT_BYTES =
  DURESS_PADDED_PLAINTEXT_BYTES + AES_GCM_TAG_LENGTH_BITS / 8; // 16,400 bytes

export interface DuressEnvelopeRecord {
  /** Base64 AES-256-GCM ciphertext + 128-bit tag (always 16,400 bytes raw) */
  encrypted_blob: string;
  /** Base64 12-byte IV */
  iv: string;
  /** Base64 16-byte KDF salt */
  kdf_salt: string;
  /** KDF algorithm ('pbkdf2' | 'argon2id') */
  kdf_algorithm: KdfAlgorithm;
  /** KDF iterations */
  kdf_iterations: number;
  /** Whether silent audit beacon should fire on duress unlock (stored inside encrypted payload) */
}

interface DuressInnerPayload {
  v: 1;
  silent_alert: boolean;
  emergency_webhook_url?: string;
  items: VaultItem[];
}

/**
 * Generates realistic, low-criticality decoy accounts with valid Base32 TOTP seeds
 * so that 6-digit codes rotate normally on screen under physical inspection.
 */
export function generateDefaultDecoyItems(now = Date.now()): VaultItem[] {
  return [
    normalizeVaultItem({
      id: 'decoy-gmail-personal',
      type: 'login',
      issuer: 'Google',
      account: 'personal.archive.mail@gmail.com',
      secret: 'JBSWY3DPEHPK3PXP',
      login_data: {
        username: 'personal.archive.mail@gmail.com',
        password: 'Summer-Breeze-Coffee-2024!',
        urls: ['https://accounts.google.com'],
        totp_seed: 'JBSWY3DPEHPK3PXP',
      },
      tags: ['Personal'],
      pinned: true,
      created_at: now - 86400000 * 45,
      updated_at: now - 86400000 * 10,
    }),
    normalizeVaultItem({
      id: 'decoy-spotify',
      type: 'login',
      issuer: 'Spotify',
      account: 'music.listener@gmail.com',
      secret: '',
      login_data: {
        username: 'music.listener@gmail.com',
        password: 'Indie-Rock-Playlist-88#',
        urls: ['https://accounts.spotify.com'],
      },
      tags: ['Media'],
      pinned: false,
      created_at: now - 86400000 * 30,
      updated_at: now - 86400000 * 5,
    }),
    normalizeVaultItem({
      id: 'decoy-reddit',
      type: 'totp',
      issuer: 'Reddit',
      account: 'u/casual_reader_ar',
      secret: 'GEZDGNBVGY3TQOJQ',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      tags: ['Social'],
      pinned: false,
      created_at: now - 86400000 * 20,
      updated_at: now - 86400000 * 2,
    }),
    normalizeVaultItem({
      id: 'decoy-discord',
      type: 'totp',
      issuer: 'Discord',
      account: 'gamer_lobby#4021',
      secret: 'MFRGGZDFMZTWQ2LK',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      tags: ['Social'],
      pinned: false,
      created_at: now - 86400000 * 14,
      updated_at: now - 86400000 * 1,
    }),
  ];
}

/**
 * Pads a UTF-8 JSON payload to `DURESS_PADDED_PLAINTEXT_BYTES` (16 KiB) using a
 * 4-byte Big-Endian length prefix followed by JSON bytes and CSPRNG random padding.
 */
function encodeFixedSizePlaintext(payload: DuressInnerPayload): Uint8Array {
  const encoder = new TextEncoder();
  const jsonBytes = encoder.encode(JSON.stringify(payload));
  if (jsonBytes.byteLength + 4 > DURESS_PADDED_PLAINTEXT_BYTES) {
    throw new Error(
      `Decoy vault payload exceeds fixed envelope capacity (${DURESS_PADDED_PLAINTEXT_BYTES} bytes)`
    );
  }

  const buffer = new Uint8Array(DURESS_PADDED_PLAINTEXT_BYTES);
  // Fill entire buffer with CSPRNG noise first so unused tail is high-entropy
  crypto.getRandomValues(buffer);

  const view = new DataView(buffer.buffer);
  view.setUint32(0, jsonBytes.byteLength, false);
  buffer.set(jsonBytes, 4);
  return buffer;
}

/**
 * Unpacks a fixed-size 16 KiB decrypted buffer back into `DuressInnerPayload`.
 */
function decodeFixedSizePlaintext(paddedBuffer: ArrayBuffer): DuressInnerPayload {
  if (paddedBuffer.byteLength !== DURESS_PADDED_PLAINTEXT_BYTES) {
    throw new Error('Invalid decrypted duress envelope size');
  }
  const view = new DataView(paddedBuffer);
  const jsonLength = view.getUint32(0, false);
  if (jsonLength === 0 || jsonLength + 4 > DURESS_PADDED_PLAINTEXT_BYTES) {
    throw new Error('Corrupted duress payload length header');
  }

  const jsonBytes = new Uint8Array(paddedBuffer, 4, jsonLength);
  const decoder = new TextDecoder();
  const parsed = JSON.parse(decoder.decode(jsonBytes)) as DuressInnerPayload;
  if (!parsed || parsed.v !== 1 || !Array.isArray(parsed.items)) {
    throw new Error('Invalid duress inner payload schema');
  }
  return parsed;
}

/**
 * Creates a cryptographically indistinguishable Duress Vault envelope encrypted
 * under `duressPassword`.
 */
export async function createDuressVaultEnvelope(
  duressPassword: string,
  options: {
    decoyItems?: VaultItem[];
    silentAlert?: boolean;
    emergencyWebhookUrl?: string;
    kdfAlgorithm?: KdfAlgorithm;
    kdfIterations?: number;
  } = {}
): Promise<DuressEnvelopeRecord> {
  if (!duressPassword || duressPassword.trim().length < 8) {
    throw new Error(
      'La contraseña bajo coacción debe tener al menos 8 caracteres.'
    );
  }

  const kdfAlgorithm = options.kdfAlgorithm ?? 'argon2id';
  const kdfIterations =
    options.kdfIterations ?? (kdfAlgorithm === 'argon2id' ? 3 : 600000);
  const saltBytes = generateSalt();
  const ivBytes = generateIv();

  const duressKey = await deriveMasterKeyDirect(duressPassword, saltBytes, {
    algorithm: kdfAlgorithm,
    iterations: kdfIterations,
  });

  const innerPayload: DuressInnerPayload = {
    v: 1,
    silent_alert: options.silentAlert ?? true,
    emergency_webhook_url: options.emergencyWebhookUrl,
    items: (options.decoyItems ?? generateDefaultDecoyItems()).map(
      normalizeVaultItem
    ),
  };

  const fixedPlaintext = encodeFixedSizePlaintext(innerPayload);

  const ciphertextBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    duressKey,
    fixedPlaintext as unknown as ArrayBuffer
  );

  return {
    encrypted_blob: bytesToBase64(new Uint8Array(ciphertextBuffer)),
    iv: bytesToBase64(ivBytes),
    kdf_salt: bytesToBase64(saltBytes),
    kdf_algorithm: kdfAlgorithm,
    kdf_iterations: kdfIterations,
  };
}

/**
 * Generates a random chaff envelope with the exact same byte length, IV length,
 * salt length, and KDF metadata as an active Duress Vault, encrypted under an
 * ephemeral random key that is immediately discarded.
 *
 * Guarantees that an unconfigured slot is mathematically indistinguishable from
 * an active Duress Vault slot.
 */
export async function generateChaffDuressEnvelope(
  kdfAlgorithm: KdfAlgorithm = 'argon2id',
  kdfIterations?: number
): Promise<DuressEnvelopeRecord> {
  const resolvedIterations =
    kdfIterations ?? (kdfAlgorithm === 'argon2id' ? 3 : 600000);
  const saltBytes = generateSalt();
  const ivBytes = generateIv();
  const ephemeralKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );

  const randomPlaintext = new Uint8Array(DURESS_PADDED_PLAINTEXT_BYTES);
  crypto.getRandomValues(randomPlaintext);

  const ciphertextBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    ephemeralKey,
    randomPlaintext as unknown as ArrayBuffer
  );

  return {
    encrypted_blob: bytesToBase64(new Uint8Array(ciphertextBuffer)),
    iv: bytesToBase64(ivBytes),
    kdf_salt: bytesToBase64(saltBytes),
    kdf_algorithm: kdfAlgorithm,
    kdf_iterations: resolvedIterations,
  };
}

export interface DuressUnlockResult {
  matched: boolean;
  items: VaultItem[];
  masterKey: CryptoKey | null;
  silentAlert: boolean;
  emergencyWebhookUrl?: string;
}

/**
 * Attempts to decrypt a `DuressEnvelopeRecord` using a candidate password.
 * If the password does not match (or if the envelope is random chaff), AES-GCM
 * authentication fails cleanly and returns `{ matched: false }`.
 */
export async function tryUnlockDuressEnvelope(
  candidatePassword: string,
  envelope: DuressEnvelopeRecord | null | undefined
): Promise<DuressUnlockResult> {
  if (!envelope || !candidatePassword) {
    return { matched: false, items: [], masterKey: null, silentAlert: false };
  }

  try {
    const saltBytes = base64ToBytes(envelope.kdf_salt);
    const ivBytes = base64ToBytes(envelope.iv);
    const ciphertextBytes = base64ToBytes(envelope.encrypted_blob);

    if (ivBytes.length !== AES_GCM_IV_LENGTH_BYTES) {
      return { matched: false, items: [], masterKey: null, silentAlert: false };
    }

    const resolvedAlgo: KdfAlgorithm = envelope.kdf_algorithm ?? 'pbkdf2';
    const candidateKey = await deriveMasterKeyDirect(
      candidatePassword,
      saltBytes,
      {
        algorithm: resolvedAlgo,
        iterations: envelope.kdf_iterations ?? (resolvedAlgo === 'argon2id' ? 3 : 600000),
      }
    );

    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivBytes as unknown as ArrayBuffer,
        tagLength: AES_GCM_TAG_LENGTH_BITS,
      },
      candidateKey,
      ciphertextBytes as unknown as ArrayBuffer
    );

    const inner = decodeFixedSizePlaintext(decryptedBuffer);
    return {
      matched: true,
      items: inner.items.map(normalizeVaultItem),
      masterKey: candidateKey,
      silentAlert: Boolean(inner.silent_alert),
      emergencyWebhookUrl: inner.emergency_webhook_url,
    };
  } catch {
    return { matched: false, items: [], masterKey: null, silentAlert: false };
  }
}

/**
 * Persists a Duress Vault envelope (or Chaff envelope) to local storage.
 */
export function saveLocalDuressEnvelope(envelope: DuressEnvelopeRecord): void {
  try {
    localStorage.setItem(DURESS_STORAGE_KEY, JSON.stringify(envelope));
  } catch {
    // Ignore storage quota errors
  }
}

/**
 * Loads the Duress Vault envelope from local storage.
 */
export function loadLocalDuressEnvelope(): DuressEnvelopeRecord | null {
  try {
    const raw = localStorage.getItem(DURESS_STORAGE_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as DuressEnvelopeRecord;
  } catch {
    return null;
  }
}

/**
 * Replaces any active Duress Vault with a fresh indistinguishable Chaff envelope.
 */
export async function resetToChaffDuressEnvelope(): Promise<DuressEnvelopeRecord> {
  const chaff = await generateChaffDuressEnvelope();
  saveLocalDuressEnvelope(chaff);
  return chaff;
}

export type DuressFetchFn = (
  url: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    keepalive?: boolean;
  }
) => Promise<unknown>;

/**
 * Dispatches a silent, non-blocking coercion audit alert (`keepalive: true`)
 * without ever throwing or exposing any visual hint in the UI.
 */
export async function triggerSilentDuressAuditAlert(options: {
  sessionToken?: string;
  userId?: string;
  emergencyWebhookUrl?: string;
  fetchImpl?: DuressFetchFn;
}): Promise<void> {
  const fetcher: DuressFetchFn | undefined =
    options.fetchImpl ?? (globalThis.fetch as unknown as DuressFetchFn | undefined);
  if (typeof fetcher !== 'function') return;

  const tasks: Promise<unknown>[] = [];

  const validWebhook =
    options.emergencyWebhookUrl && /^https:\/\//i.test(options.emergencyWebhookUrl)
      ? options.emergencyWebhookUrl
      : undefined;

  if (options.sessionToken && options.userId) {
    tasks.push(
      fetcher('/api/security/duress-alert', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': options.userId,
          'X-Session-Token': options.sessionToken,
        },
        body: JSON.stringify({
          reason: 'SESSION_VERIFICATION',
          ...(validWebhook ? { webhook_url: validWebhook } : {}),
        }),
        keepalive: true,
      }).catch(() => undefined)
    );
  } else if (validWebhook) {
    // Offline/unauthenticated fallback when no server proxy is available
    tasks.push(
      fetcher(validWebhook, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          event: 'SECURITY_HEARTBEAT_CHECK',
          timestamp: new Date().toISOString(),
        }),
        keepalive: true,
      }).catch(() => undefined)
    );
  }

  await Promise.allSettled(tasks);
}

/**
 * Syncs a local Duress/Chaff 16,400-byte envelope to Cloudflare D1 (`PUT /api/vault/duress`).
 */
export async function syncDuressEnvelopeToServer(
  userId: string,
  sessionToken: string | undefined,
  envelope: DuressEnvelopeRecord,
  apiBaseUrl = ''
): Promise<boolean> {
  if (!userId || !sessionToken) return false;
  try {
    const res = await fetch(`${apiBaseUrl}/api/vault/duress`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
      body: JSON.stringify(envelope),
    });
    return res.ok;
  } catch {
    return false;
  }
}

/**
 * Fetches the stored Duress/Chaff envelope from Cloudflare D1 (`GET /api/vault/duress`).
 */
export async function fetchDuressEnvelopeFromServer(
  userId: string,
  sessionToken: string | undefined,
  apiBaseUrl = ''
): Promise<DuressEnvelopeRecord | null> {
  if (!userId || !sessionToken) return null;
  try {
    const res = await fetch(`${apiBaseUrl}/api/vault/duress`, {
      method: 'GET',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
    });
    if (!res.ok) return null;
    const json = (await res.json()) as {
      success?: boolean;
      data?: { duress_envelope?: DuressEnvelopeRecord | null };
    };
    return json.data?.duress_envelope ?? null;
  } catch {
    return null;
  }
}
