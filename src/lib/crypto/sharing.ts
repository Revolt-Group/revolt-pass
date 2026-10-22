/**
 * Revolt Pass - Zero-Knowledge Secure Item Sharing Module (Milestone v2.5 / ADR-014)
 *
 * Implements ECIES (Elliptic Curve Integrated Encryption Scheme) using native Web Crypto API:
 * - ECDH on NIST P-384 (secp384r1) for Diffie-Hellman key agreement (384-bit shared secret)
 * - HKDF-SHA256 (RFC 5869) for deterministic 256-bit wrapping key derivation
 * - AES-256-GCM (96-bit IV, 128-bit auth tag) for item key encapsulation and item payload encryption
 *
 * Zero-Knowledge Invariant:
 * - The user's ECDH private key is NEVER transmitted to the server in plaintext.
 * - Cloudflare D1 only stores `encrypted_item` and `encrypted_item_key`.
 */

import type {
  VaultItem,
  SharedItemRecord,
  SharedItemPackage,
  UserECDHKeyPair,
  WrappedECDHPrivateKey,
} from '../../types/vault.ts';
import {
  AES_GCM_IV_LENGTH_BYTES,
  AES_GCM_TAG_LENGTH_BITS,
  bytesToBase64,
  base64ToBytes,
  generateIv,
  generateItemKey,
  unwrapItemKey,
  normalizeVaultItem,
} from './vault.ts';

export const ECDH_CURVE = 'P-384';
export const ECDH_SHARED_SECRET_BITS = 384; // 48 bytes for P-384
export const SHARED_ITEM_HKDF_INFO = 'revolt-pass-shared-item-v1';
export const DEFAULT_HKDF_SALT = new TextEncoder().encode('revolt-pass-ecdh-hkdf-salt-v1');

/**
 * Generates a fresh NIST P-384 ECDH key pair in client memory.
 * The public key is exported as SPKI Base64 for D1 discovery.
 * The private key is wrapped under the user's masterKey and stored in their encrypted vault.
 */
export async function generateUserECDHKeyPair(): Promise<UserECDHKeyPair> {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'ECDH',
      namedCurve: ECDH_CURVE,
    },
    true,
    ['deriveBits']
  );

  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
  };
}

/**
 * Exports an ECDH P-384 public key into Base64-encoded SPKI format.
 */
export async function exportECDHPublicKey(publicKey: CryptoKey): Promise<string> {
  const spkiBuffer = await crypto.subtle.exportKey('spki', publicKey);
  return bytesToBase64(new Uint8Array(spkiBuffer));
}

/**
 * Imports an ECDH P-384 public key from Base64-encoded SPKI format.
 */
export async function importECDHPublicKey(b64spki: string): Promise<CryptoKey> {
  const spkiBytes = base64ToBytes(b64spki);
  return crypto.subtle.importKey(
    'spki',
    spkiBytes as unknown as ArrayBuffer,
    {
      name: 'ECDH',
      namedCurve: ECDH_CURVE,
    },
    true,
    []
  );
}

/**
 * Computes a human-readable SHA-256 fingerprint of an ECDH public key
 * for out-of-band verification (mitigates VEC-NEW-01 Key Substitution Attack).
 * Format: 8 groups of 4 uppercase hex characters separated by colons (e.g., "A1B2:C3D4:...").
 */
export async function computeECDHPublicKeyFingerprint(
  publicKeyOrSpkiBase64: CryptoKey | string
): Promise<string> {
  const spkiBytes =
    typeof publicKeyOrSpkiBase64 === 'string'
      ? base64ToBytes(publicKeyOrSpkiBase64)
      : new Uint8Array(await crypto.subtle.exportKey('spki', publicKeyOrSpkiBase64));

  const digestBuffer = await crypto.subtle.digest(
    'SHA-256',
    spkiBytes as unknown as ArrayBuffer
  );
  const digestBytes = new Uint8Array(digestBuffer);

  // Use first 16 bytes (128 bits) formatted as 8 blocks of 4 hex characters
  const hexGroups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    const group =
      digestBytes[i].toString(16).padStart(2, '0').toUpperCase() +
      digestBytes[i + 1].toString(16).padStart(2, '0').toUpperCase();
    hexGroups.push(group);
  }
  return hexGroups.join(':');
}

/**
 * Encrypts (wraps) the user's ECDH P-384 private key (PKCS#8) under their AES-256-GCM MasterKey.
 * Ensures the private key never exists in plaintext in IndexedDB or local storage.
 */
export async function wrapECDHPrivateKey(
  privateKey: CryptoKey,
  masterKey: CryptoKey,
  publicKey?: CryptoKey
): Promise<WrappedECDHPrivateKey> {
  const pkcs8Buffer = await crypto.subtle.exportKey('pkcs8', privateKey);
  const iv = generateIv();

  const ciphertextBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    masterKey,
    pkcs8Buffer
  );

  const result: WrappedECDHPrivateKey = {
    encrypted_private_key: bytesToBase64(new Uint8Array(ciphertextBuffer)),
    private_key_iv: bytesToBase64(iv),
  };

  if (publicKey) {
    result.public_key_spki = await exportECDHPublicKey(publicKey);
  }

  return result;
}

/**
 * Decrypts (unwraps) the user's ECDH P-384 private key using their AES-256-GCM MasterKey.
 */
export async function unwrapECDHPrivateKey(
  wrapped: WrappedECDHPrivateKey,
  masterKey: CryptoKey
): Promise<CryptoKey> {
  const ivBytes = base64ToBytes(wrapped.private_key_iv);
  const ciphertextBytes = base64ToBytes(wrapped.encrypted_private_key);

  if (ivBytes.length !== AES_GCM_IV_LENGTH_BYTES) {
    throw new Error(`Invalid ECDH private key IV length: ${ivBytes.length} bytes (12 bytes required)`);
  }

  const pkcs8Buffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    masterKey,
    ciphertextBytes as unknown as ArrayBuffer
  );

  return crypto.subtle.importKey(
    'pkcs8',
    pkcs8Buffer,
    {
      name: 'ECDH',
      namedCurve: ECDH_CURVE,
    },
    true,
    ['deriveBits']
  );
}

/**
 * Derives a 256-bit AES-GCM wrapping key from an ECDH P-384 key agreement and HKDF-SHA256.
 * Both (senderPrivateKey + recipientPublicKey) and (recipientPrivateKey + senderPublicKey)
 * mathematically produce the exact same 384-bit ECDH shared secret Z and identical AES-256-GCM key.
 */
export async function deriveWrappingKey(
  ownPrivateKey: CryptoKey,
  otherPartyPublicKey: CryptoKey,
  salt: Uint8Array = DEFAULT_HKDF_SALT,
  info: string = SHARED_ITEM_HKDF_INFO
): Promise<CryptoKey> {
  // 1. Perform ECDH P-384 key agreement -> 384 bits (48 bytes) shared secret Z
  const sharedSecretBits = await crypto.subtle.deriveBits(
    {
      name: 'ECDH',
      public: otherPartyPublicKey,
    },
    ownPrivateKey,
    ECDH_SHARED_SECRET_BITS
  );

  // 2. Import raw shared secret into HKDF
  const hkdfBaseKey = await crypto.subtle.importKey(
    'raw',
    sharedSecretBits,
    { name: 'HKDF' },
    false,
    ['deriveKey', 'deriveBits']
  );

  // 3. Derive 256-bit AES-GCM WrappingKey via HKDF-SHA256
  const infoBytes = new TextEncoder().encode(info);
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: salt as unknown as ArrayBuffer,
      info: infoBytes as unknown as ArrayBuffer,
    },
    hkdfBaseKey,
    256
  );

  return crypto.subtle.importKey(
    'raw',
    derivedBits,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypts a VaultItem for secure Zero-Knowledge sharing with a recipient.
 *
 * 1. Uses the item's existing 256-bit `item_key` (if `masterKey` and `item.encrypted_key` are provided)
 *    or generates a fresh 256-bit AES-GCM `item_key`.
 * 2. Encrypts the sanitized VaultItem JSON with `item_key` and a fresh 12-byte `item_iv`.
 * 3. Derives a 256-bit `wrappingKey` via ECDH P-384 + HKDF-SHA256 (salted with `key_iv`).
 * 4. Wraps `item_key` under `wrappingKey` with `key_iv`.
 */
export async function encryptSharedItem(
  item: VaultItem,
  senderPrivateKey: CryptoKey,
  recipientPublicKey: CryptoKey,
  masterKey?: CryptoKey
): Promise<SharedItemPackage> {
  // 1. Resolve or generate per-item symmetric AES-256-GCM key
  let itemKey: CryptoKey;
  if (item.encrypted_key && masterKey) {
    try {
      itemKey = await unwrapItemKey(item.encrypted_key, masterKey);
    } catch {
      itemKey = await generateItemKey();
    }
  } else {
    itemKey = await generateItemKey();
  }

  // 2. Strip owner-specific local wrapping/sharing fields before encrypting payload
  const sanitizedItem: VaultItem = {
    ...normalizeVaultItem(item),
    encrypted_key: undefined,
    shared_meta: undefined,
    folder_id: undefined,
    deleted_at: null,
  };

  const plaintextBytes = new TextEncoder().encode(JSON.stringify(sanitizedItem));
  const itemIv = generateIv();

  const encryptedItemBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: itemIv as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    itemKey,
    plaintextBytes as unknown as ArrayBuffer
  );

  // 3. Derive ECDH + HKDF-SHA256 wrapping key using fresh 12-byte keyIv as salt
  const keyIv = generateIv();
  const wrappingKey = await deriveWrappingKey(
    senderPrivateKey,
    recipientPublicKey,
    keyIv,
    SHARED_ITEM_HKDF_INFO
  );

  // 4. Wrap itemKey under wrappingKey using AES-256-GCM
  const rawItemKey = await crypto.subtle.exportKey('raw', itemKey);
  const encryptedItemKeyBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: keyIv as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    wrappingKey,
    rawItemKey
  );

  return {
    source_item_id: item.id,
    encrypted_item: bytesToBase64(new Uint8Array(encryptedItemBuffer)),
    item_iv: bytesToBase64(itemIv),
    encrypted_item_key: bytesToBase64(new Uint8Array(encryptedItemKeyBuffer)),
    key_iv: bytesToBase64(keyIv),
  };
}

/**
 * Decrypts a SharedItemRecord received from Cloudflare D1 in volatile client RAM.
 * Throws an immediate Web Crypto OperationError if:
 * - Any bit of `encrypted_item` or `encrypted_item_key` was tampered with, OR
 * - The recipientPrivateKey / senderPublicKey pair does not match the encapsulating keys.
 */
export async function decryptSharedItem(
  record: SharedItemRecord,
  recipientPrivateKey: CryptoKey,
  senderPublicKey: CryptoKey
): Promise<VaultItem> {
  const keyIvBytes = base64ToBytes(record.key_iv);
  const itemIvBytes = base64ToBytes(record.item_iv);

  if (keyIvBytes.length !== AES_GCM_IV_LENGTH_BYTES) {
    throw new Error(`Invalid shared item key_iv length: ${keyIvBytes.length} bytes (12 bytes required)`);
  }
  if (itemIvBytes.length !== AES_GCM_IV_LENGTH_BYTES) {
    throw new Error(`Invalid shared item item_iv length: ${itemIvBytes.length} bytes (12 bytes required)`);
  }

  // 1. Derive the identical wrappingKey via ECDH(recipientPrivateKey, senderPublicKey) + HKDF-SHA256
  const wrappingKey = await deriveWrappingKey(
    recipientPrivateKey,
    senderPublicKey,
    keyIvBytes,
    SHARED_ITEM_HKDF_INFO
  );

  // 2. Unwrap item_key (verifies 128-bit GCM auth tag on encrypted_item_key)
  const encryptedItemKeyBytes = base64ToBytes(record.encrypted_item_key);
  const rawItemKeyBuffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: keyIvBytes as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    wrappingKey,
    encryptedItemKeyBytes as unknown as ArrayBuffer
  );

  const itemKey = await crypto.subtle.importKey(
    'raw',
    rawItemKeyBuffer,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  // 3. Decrypt the VaultItem payload (verifies 128-bit GCM auth tag on encrypted_item)
  const encryptedItemBytes = base64ToBytes(record.encrypted_item);
  const decryptedItemBuffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: itemIvBytes as unknown as ArrayBuffer,
      tagLength: AES_GCM_TAG_LENGTH_BITS,
    },
    itemKey,
    encryptedItemBytes as unknown as ArrayBuffer
  );

  const jsonString = new TextDecoder().decode(decryptedItemBuffer);
  const parsed = JSON.parse(jsonString) as Partial<VaultItem>;
  const normalized = normalizeVaultItem(parsed);

  return {
    ...normalized,
    shared_meta: {
      shared_item_id: record.id,
      owner_username: record.owner_username,
      recipient_username: record.recipient_username,
      permissions: record.permissions,
      is_received: true,
      version: record.version,
    },
  };
}
