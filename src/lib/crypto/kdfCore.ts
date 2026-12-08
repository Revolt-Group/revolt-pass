/**
 * Pure Master Key Derivation Core (KDF) — zero Web Worker references.
 * Safe to bundle into MV3 Extension Service Workers, Node.js CLI (`rpctl`), and tests
 * without emitting an unused `kdf.worker.js` chunk.
 */

import { argon2id } from 'hash-wasm';

export type KdfAlgorithm = 'pbkdf2' | 'argon2id';

export const DEFAULT_KDF_ALGORITHM: KdfAlgorithm = 'argon2id';
export const DEFAULT_ARGON2ID_ITERATIONS = 3;
export const DEFAULT_ARGON2ID_MEMORY_KIB = 65536; // 64 MB
export const DEFAULT_PBKDF2_ITERATIONS = 600000;
export const DEFAULT_SALT_LENGTH_BYTES = 16;
export const ZK_AUTH_HKDF_SALT = new TextEncoder().encode('revolt-pass-zk-auth-salt-v1');
export const ZK_AUTH_HKDF_INFO = new TextEncoder().encode('revolt-pass-zk-auth-key-v1');

export interface DeriveKeyOptions {
  algorithm?: KdfAlgorithm;
  iterations?: number;
  memorySize?: number;
  extractable?: boolean;
}

/**
 * Derives an independent 256-bit Zero-Knowledge authentication key (`auth_key`)
 * from `masterKey` using HKDF-SHA256 with domain separation (ADR-020).
 */
export async function deriveAuthKey(masterKey: CryptoKey): Promise<string> {
  const rawMasterBuffer = await crypto.subtle.exportKey('raw', masterKey);
  const rawMasterBytes = new Uint8Array(rawMasterBuffer);

  try {
    const hkdfBaseKey = await crypto.subtle.importKey(
      'raw',
      rawMasterBytes as unknown as BufferSource,
      'HKDF',
      false,
      ['deriveBits']
    );

    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: ZK_AUTH_HKDF_SALT as unknown as ArrayBuffer,
        info: ZK_AUTH_HKDF_INFO as unknown as ArrayBuffer,
      },
      hkdfBaseKey,
      256
    );

    const derivedBytes = new Uint8Array(derivedBits);
    let binary = '';
    for (let i = 0; i < derivedBytes.byteLength; i++) {
      binary += String.fromCharCode(derivedBytes[i]);
    }
    const authKeyBase64 = btoa(binary);
    derivedBytes.fill(0);
    return authKeyBase64;
  } finally {
    rawMasterBytes.fill(0);
  }
}

/**
 * Generates a cryptographically secure 16-byte (128-bit) salt.
 */
export function generateSalt(length = DEFAULT_SALT_LENGTH_BYTES): Uint8Array {
  const salt = new Uint8Array(length);
  crypto.getRandomValues(salt);
  return salt;
}

export function resolveKdfParams(
  optionsOrIterations?: number | DeriveKeyOptions,
  extractable = true
): {
  algorithm: KdfAlgorithm;
  iterations?: number;
  memorySize?: number;
  isExtractable: boolean;
} {
  if (typeof optionsOrIterations === 'number') {
    return {
      algorithm: 'pbkdf2',
      iterations: optionsOrIterations,
      isExtractable: extractable,
    };
  }

  if (typeof optionsOrIterations === 'object') {
    return {
      algorithm: optionsOrIterations.algorithm ?? DEFAULT_KDF_ALGORITHM,
      iterations: optionsOrIterations.iterations,
      memorySize: optionsOrIterations.memorySize,
      isExtractable: optionsOrIterations.extractable ?? extractable,
    };
  }

  return {
    algorithm: DEFAULT_KDF_ALGORITHM,
    iterations: DEFAULT_ARGON2ID_ITERATIONS,
    memorySize: DEFAULT_ARGON2ID_MEMORY_KIB,
    isExtractable: extractable,
  };
}

/**
 * Derives a symmetric AES-GCM (256-bit) CryptoKey directly in the current thread.
 */
export async function deriveMasterKeyDirect(
  password: string,
  salt: Uint8Array,
  optionsOrIterations?: number | DeriveKeyOptions,
  extractable = true
): Promise<CryptoKey> {
  const params = resolveKdfParams(optionsOrIterations, extractable);

  if (params.algorithm === 'argon2id') {
    const derivedBytes = await argon2id({
      password,
      salt,
      iterations: params.iterations ?? DEFAULT_ARGON2ID_ITERATIONS,
      memorySize: params.memorySize ?? DEFAULT_ARGON2ID_MEMORY_KIB,
      parallelism: 1,
      hashLength: 32,
      outputType: 'binary',
    });

    const masterKey = await crypto.subtle.importKey(
      'raw',
      derivedBytes as unknown as BufferSource,
      { name: 'AES-GCM', length: 256 },
      params.isExtractable,
      ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
    );

    derivedBytes.fill(0);
    return masterKey;
  }

  const encoder = new TextEncoder();
  const passwordBytes = encoder.encode(password);

  const baseKey = await crypto.subtle.importKey(
    'raw',
    passwordBytes,
    'PBKDF2',
    false,
    ['deriveKey']
  );

  const masterKey = await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as unknown as ArrayBuffer,
      iterations: params.iterations ?? DEFAULT_PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    params.isExtractable,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );

  return masterKey;
}
