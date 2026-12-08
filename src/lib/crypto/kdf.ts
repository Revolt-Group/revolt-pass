/**
 * Master Key Derivation Module (KDF).
 * Re-exports pure KDF routines from `kdfCore.ts` and adds browser Web Worker offloading.
 */

import type { KdfWorkerRequest, KdfWorkerResponse } from './kdf.worker.ts';
import {
  deriveMasterKeyDirect,
  resolveKdfParams,
  type DeriveKeyOptions,
} from './kdfCore.ts';

export {
  DEFAULT_KDF_ALGORITHM,
  DEFAULT_ARGON2ID_ITERATIONS,
  DEFAULT_ARGON2ID_MEMORY_KIB,
  DEFAULT_PBKDF2_ITERATIONS,
  DEFAULT_SALT_LENGTH_BYTES,
  ZK_AUTH_HKDF_SALT,
  ZK_AUTH_HKDF_INFO,
  deriveAuthKey,
  generateSalt,
  deriveMasterKeyDirect,
  type KdfAlgorithm,
  type DeriveKeyOptions,
} from './kdfCore.ts';

/**
 * Derives a symmetric AES-GCM (256-bit) CryptoKey using a background Web Worker
 * to prevent UI freezes during heavy computation.
 *
 * If the environment lacks Web Worker support (e.g. Vitest / Node.js / MV3 Service Worker),
 * safely falls back to `deriveMasterKeyDirect`.
 */
export async function deriveMasterKey(
  password: string,
  salt: Uint8Array,
  optionsOrIterations?: number | DeriveKeyOptions,
  extractable = true
): Promise<CryptoKey> {
  const hasWorkerSupport = typeof window !== 'undefined' && typeof Worker !== 'undefined';

  if (!hasWorkerSupport) {
    return deriveMasterKeyDirect(password, salt, optionsOrIterations, extractable);
  }

  const params = resolveKdfParams(optionsOrIterations, extractable);

  return new Promise((resolve, reject) => {
    let worker: Worker | null = null;
    const requestId = `kdf_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`;

    try {
      worker = new Worker(new URL('./kdf.worker.ts', import.meta.url), {
        type: 'module',
      });

      worker.onmessage = async (event: MessageEvent<KdfWorkerResponse>) => {
        const data = event.data;
        if (data.id !== requestId) return;

        if (data.success) {
          try {
            const masterKey = await crypto.subtle.importKey(
              'raw',
              data.derivedBits,
              { name: 'AES-GCM', length: 256 },
              params.isExtractable,
              ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
            );

            // Memory hygiene: zeroize received buffer in-place
            new Uint8Array(data.derivedBits).fill(0);

            resolve(masterKey);
          } catch (importErr) {
            reject(importErr);
          } finally {
            worker?.terminate();
          }
        } else {
          worker?.terminate();
          reject(new Error(data.error));
        }
      };

      worker.onerror = () => {
        worker?.terminate();
        deriveMasterKeyDirect(password, salt, optionsOrIterations, extractable).then(resolve).catch(reject);
      };

      const request: KdfWorkerRequest = {
        id: requestId,
        password,
        salt,
        algorithm: params.algorithm,
        iterations: params.iterations,
        memorySize: params.memorySize,
      };

      worker.postMessage(request);
    } catch {
      worker?.terminate();
      deriveMasterKeyDirect(password, salt, optionsOrIterations, extractable).then(resolve).catch(reject);
    }
  });
}
