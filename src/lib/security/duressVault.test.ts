// @vitest-environment node
import { describe, it, expect, vi } from 'vitest';
import { base64ToBytes } from '../crypto/vault.ts';
import {
  createDuressVaultEnvelope,
  DURESS_EXPECTED_CIPHERTEXT_BYTES,
  generateChaffDuressEnvelope,
  generateDefaultDecoyItems,
  triggerSilentDuressAuditAlert,
  tryUnlockDuressEnvelope,
} from './duressVault.ts';

function computeByteEntropy(bytes: Uint8Array): number {
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  let entropy = 0;
  const total = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] > 0) {
      const p = counts[i] / total;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

describe('Milestone v2.4 — Duress Password & Plausible Deniability Decoy Vault (ADR-019)', () => {
  const primaryPassword = 'Real-Vault-Master-Password-999!';
  const duressPassword = 'Coercion-Decoy-Password-111!';

  it('unlocks realistic decoy items when the Duress Password is entered and rejects the Primary Password', async () => {
    const envelope = await createDuressVaultEnvelope(duressPassword, {
      kdfAlgorithm: 'pbkdf2',
      kdfIterations: 1000,
      silentAlert: true,
      emergencyWebhookUrl: 'https://alerts.example.org/webhook',
    });

    // Primary password MUST NOT unlock the duress envelope
    const wrongAttempt = await tryUnlockDuressEnvelope(
      primaryPassword,
      envelope
    );
    expect(wrongAttempt.matched).toBe(false);
    expect(wrongAttempt.items).toHaveLength(0);

    // Duress password unlocks the decoy items cleanly
    const rightAttempt = await tryUnlockDuressEnvelope(
      duressPassword,
      envelope
    );
    expect(rightAttempt.matched).toBe(true);
    expect(rightAttempt.items.length).toBeGreaterThanOrEqual(4);
    expect(rightAttempt.silentAlert).toBe(true);
    expect(rightAttempt.emergencyWebhookUrl).toBe(
      'https://alerts.example.org/webhook'
    );
    expect(rightAttempt.items[0].issuer).toBe('Google');
  });

  it('guarantees structural and cryptographic indistinguishability between an active Duress Envelope and a Chaff Envelope', async () => {
    const activeEnvelope = await createDuressVaultEnvelope(duressPassword, {
      kdfAlgorithm: 'pbkdf2',
      kdfIterations: 1000,
      decoyItems: generateDefaultDecoyItems(),
    });
    const chaffEnvelope = await generateChaffDuressEnvelope('pbkdf2', 1000);

    const activeCiphertext = base64ToBytes(activeEnvelope.encrypted_blob);
    const chaffCiphertext = base64ToBytes(chaffEnvelope.encrypted_blob);

    // Exact same padded ciphertext byte size (16,384 + 16 = 16,400 bytes)
    expect(activeCiphertext.byteLength).toBe(DURESS_EXPECTED_CIPHERTEXT_BYTES);
    expect(chaffCiphertext.byteLength).toBe(DURESS_EXPECTED_CIPHERTEXT_BYTES);
    expect(activeCiphertext.byteLength).toBe(chaffCiphertext.byteLength);

    // Exact same IV (12 bytes) and Salt (16 bytes) dimensions and KDF metadata
    expect(base64ToBytes(activeEnvelope.iv).byteLength).toBe(12);
    expect(base64ToBytes(chaffEnvelope.iv).byteLength).toBe(12);
    expect(base64ToBytes(activeEnvelope.kdf_salt).byteLength).toBe(16);
    expect(base64ToBytes(chaffEnvelope.kdf_salt).byteLength).toBe(16);
    expect(activeEnvelope.kdf_algorithm).toBe(chaffEnvelope.kdf_algorithm);
    expect(activeEnvelope.kdf_iterations).toBe(chaffEnvelope.kdf_iterations);

    // Both ciphertexts exhibit near-maximum uniform Shannon entropy (> 7.95 bits/byte)
    expect(computeByteEntropy(activeCiphertext)).toBeGreaterThan(7.95);
    expect(computeByteEntropy(chaffCiphertext)).toBeGreaterThan(7.95);

    // Neither password unlocks the chaff envelope
    const chaffAttempt = await tryUnlockDuressEnvelope(
      duressPassword,
      chaffEnvelope
    );
    expect(chaffAttempt.matched).toBe(false);
  });

  it('proxies emergency webhook via /api/security/duress-alert when authenticated and never throws on failures', async () => {
    const mockFetch = vi.fn().mockRejectedValueOnce(new Error('Network offline'));

    await expect(
      triggerSilentDuressAuditAlert({
        userId: 'usr_123',
        sessionToken: 'tok_abc',
        emergencyWebhookUrl: 'https://emergency.example.org/hook',
        fetchImpl: mockFetch as unknown as typeof fetch,
      })
    ).resolves.toBeUndefined();

    expect(mockFetch).toHaveBeenCalledTimes(1);
    expect(mockFetch).toHaveBeenNthCalledWith(
      1,
      '/api/security/duress-alert',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          'X-User-Id': 'usr_123',
          'X-Session-Token': 'tok_abc',
        }),
        body: expect.stringContaining('https://emergency.example.org/hook'),
      })
    );
  });

  it('defaults both Duress and Chaff envelopes to Argon2id (3 iterations) with exact 16,400-byte ciphertexts', async () => {
    const activeDefault = await createDuressVaultEnvelope(duressPassword);
    const chaffDefault = await generateChaffDuressEnvelope();

    expect(activeDefault.kdf_algorithm).toBe('argon2id');
    expect(activeDefault.kdf_iterations).toBe(3);
    expect(base64ToBytes(activeDefault.encrypted_blob).byteLength).toBe(
      DURESS_EXPECTED_CIPHERTEXT_BYTES
    );

    expect(chaffDefault.kdf_algorithm).toBe('argon2id');
    expect(chaffDefault.kdf_iterations).toBe(3);
    expect(base64ToBytes(chaffDefault.encrypted_blob).byteLength).toBe(
      DURESS_EXPECTED_CIPHERTEXT_BYTES
    );
  });
});
