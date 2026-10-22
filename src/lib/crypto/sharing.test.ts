import { describe, it, expect } from 'vitest';
import {
  generateUserECDHKeyPair,
  exportECDHPublicKey,
  importECDHPublicKey,
  computeECDHPublicKeyFingerprint,
  wrapECDHPrivateKey,
  unwrapECDHPrivateKey,
  deriveWrappingKey,
  encryptSharedItem,
  decryptSharedItem,
} from './sharing.ts';
import {
  generateItemKey,
  ensureItemKey,
  bytesToBase64,
  base64ToBytes,
} from './vault.ts';
import type { VaultItem, SharedItemRecord } from '../../types/vault.ts';

function flipOneBitInBase64(b64: string): string {
  const bytes = base64ToBytes(b64);
  bytes[Math.floor(bytes.length / 2)] ^= 0x01;
  return bytesToBase64(bytes);
}

describe('Zero-Knowledge ECDH P-384 Item Sharing (Milestone v2.5 / ADR-014)', () => {
  it('generates valid ECDH P-384 keypairs, exports/imports SPKI public keys, and computes deterministic fingerprints', async () => {
    const keyPair = await generateUserECDHKeyPair();
    expect(keyPair.publicKey.algorithm.name).toBe('ECDH');
    expect(keyPair.privateKey.algorithm.name).toBe('ECDH');

    const spkiB64 = await exportECDHPublicKey(keyPair.publicKey);
    expect(spkiB64.length).toBeGreaterThan(80);

    const importedPub = await importECDHPublicKey(spkiB64);
    const reExported = await exportECDHPublicKey(importedPub);
    expect(reExported).toBe(spkiB64);

    const fpFromKey = await computeECDHPublicKeyFingerprint(keyPair.publicKey);
    const fpFromB64 = await computeECDHPublicKeyFingerprint(spkiB64);
    expect(fpFromKey).toBe(fpFromB64);
    // Format: 8 blocks of 4 uppercase hex chars separated by colons
    expect(fpFromKey).toMatch(/^([0-9A-F]{4}:){7}[0-9A-F]{4}$/);
  });

  it('wraps and unwraps ECDH private key under MasterKey and rejects wrong MasterKey or tampered ciphertext', async () => {
    const masterKey = await generateItemKey();
    const wrongMasterKey = await generateItemKey();
    const { publicKey, privateKey } = await generateUserECDHKeyPair();

    const wrapped = await wrapECDHPrivateKey(privateKey, masterKey, publicKey);
    expect(wrapped.encrypted_private_key).toBeTruthy();
    expect(wrapped.private_key_iv).toBeTruthy();
    expect(wrapped.public_key_spki).toBeTruthy();

    const unwrappedPriv = await unwrapECDHPrivateKey(wrapped, masterKey);
    expect(unwrappedPriv.type).toBe('private');

    // Wrong master key must fail AES-GCM authentication
    await expect(unwrapECDHPrivateKey(wrapped, wrongMasterKey)).rejects.toThrow();

    // Flipping 1 bit in encrypted_private_key must fail AES-GCM authentication
    const tampered = {
      ...wrapped,
      encrypted_private_key: flipOneBitInBase64(wrapped.encrypted_private_key),
    };
    await expect(unwrapECDHPrivateKey(tampered, masterKey)).rejects.toThrow();
  });

  it('derives identical AES-256-GCM wrapping keys via ECDH P-384 + HKDF-SHA256 for both parties', async () => {
    const ignacio = await generateUserECDHKeyPair();
    const bruno = await generateUserECDHKeyPair();

    const salt = new TextEncoder().encode('test-salt-12bytes');
    const info = 'revolt-pass-shared-item-v1';

    const wrappingKeyIgnacio = await deriveWrappingKey(
      ignacio.privateKey,
      bruno.publicKey,
      salt,
      info
    );
    const wrappingKeyBruno = await deriveWrappingKey(
      bruno.privateKey,
      ignacio.publicKey,
      salt,
      info
    );

    const rawIgnacio = new Uint8Array(await crypto.subtle.exportKey('raw', wrappingKeyIgnacio));
    const rawBruno = new Uint8Array(await crypto.subtle.exportKey('raw', wrappingKeyBruno));

    expect(bytesToBase64(rawIgnacio)).toBe(bytesToBase64(rawBruno));
  });

  it('performs full round-trip encryptSharedItem -> decryptSharedItem preserving polymorphic fields', async () => {
    const ignacioMasterKey = await generateItemKey();
    const ignacio = await generateUserECDHKeyPair();
    const bruno = await generateUserECDHKeyPair();

    const rawItem: VaultItem = {
      id: 'vlt_github_org_totp',
      type: 'login',
      name: 'GitHub Organization Admin',
      issuer: 'GitHub',
      account: 'devops@revolt.group',
      secret: 'JBSWY3DPEHPK3PXP',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      login_data: {
        username: 'devops@revolt.group',
        password: 'CorrectHorseBatteryStaple!99',
        urls: ['https://github.com/login'],
        totp_seed: 'JBSWY3DPEHPK3PXP',
      },
      recovery_codes: [
        { code: 'REC-1111-2222', used: false },
        { code: 'REC-3333-4444', used: true },
      ],
      notes: 'Credencial compartida del equipo de infraestructura',
      pinned: true,
      tags: ['infra', 'org'],
      created_at: 1700000000000,
      updated_at: 1700000500000,
    };

    const itemWithEnvelopeKey = await ensureItemKey(rawItem, ignacioMasterKey);
    expect(itemWithEnvelopeKey.encrypted_key).toBeTruthy();

    // Ignacio encrypts the item for Bruno using Bruno's exported/imported public key
    const brunoPubSpki = await exportECDHPublicKey(bruno.publicKey);
    const brunoImportedPub = await importECDHPublicKey(brunoPubSpki);

    const pkg = await encryptSharedItem(
      itemWithEnvelopeKey,
      ignacio.privateKey,
      brunoImportedPub,
      ignacioMasterKey
    );

    expect(pkg.source_item_id).toBe(rawItem.id);
    expect(pkg.encrypted_item).not.toContain('CorrectHorseBatteryStaple');
    expect(pkg.encrypted_item).not.toContain('JBSWY3DPEHPK3PXP');

    // Simulate record stored in D1 and fetched by Bruno
    const record: SharedItemRecord = {
      id: 'shi_test_shared_001',
      owner_username: 'ignacio',
      recipient_username: 'bruno',
      source_item_id: pkg.source_item_id,
      encrypted_item: pkg.encrypted_item,
      item_iv: pkg.item_iv,
      encrypted_item_key: pkg.encrypted_item_key,
      key_iv: pkg.key_iv,
      permissions: 'read',
      version: 1,
      created_at: 1700000600,
    };

    const ignacioPubSpki = await exportECDHPublicKey(ignacio.publicKey);
    const ignacioImportedPub = await importECDHPublicKey(ignacioPubSpki);

    const decrypted = await decryptSharedItem(record, bruno.privateKey, ignacioImportedPub);

    expect(decrypted.id).toBe(rawItem.id);
    expect(decrypted.type).toBe('login');
    expect(decrypted.issuer).toBe('GitHub');
    expect(decrypted.account).toBe('devops@revolt.group');
    expect(decrypted.secret).toBe('JBSWY3DPEHPK3PXP');
    expect(decrypted.login_data?.password).toBe('CorrectHorseBatteryStaple!99');
    expect(decrypted.login_data?.urls).toEqual(['https://github.com/login']);
    expect(decrypted.recovery_codes).toEqual(rawItem.recovery_codes);
    expect(decrypted.notes).toBe(rawItem.notes);
    // Owner's local wrapped key must not leak into the shared item payload
    expect(decrypted.encrypted_key).toBeUndefined();
    expect(decrypted.shared_meta).toEqual({
      shared_item_id: 'shi_test_shared_001',
      owner_username: 'ignacio',
      recipient_username: 'bruno',
      permissions: 'read',
      is_received: true,
      version: 1,
    });
  });

  it('throws immediate OperationError when 1 bit is flipped in encrypted_item or encrypted_item_key', async () => {
    const ignacio = await generateUserECDHKeyPair();
    const bruno = await generateUserECDHKeyPair();

    const item: VaultItem = {
      id: 'vlt_totp_1',
      type: 'totp',
      issuer: 'Cloudflare',
      account: 'sec@revolt.group',
      secret: 'JBSWY3DPEHPK3PXP',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      created_at: Date.now(),
      updated_at: Date.now(),
    };

    const pkg = await encryptSharedItem(item, ignacio.privateKey, bruno.publicKey);

    const baseRecord: SharedItemRecord = {
      id: 'shi_tamper_test',
      owner_username: 'ignacio',
      source_item_id: pkg.source_item_id,
      encrypted_item: pkg.encrypted_item,
      item_iv: pkg.item_iv,
      encrypted_item_key: pkg.encrypted_item_key,
      key_iv: pkg.key_iv,
      permissions: 'read',
      version: 1,
      created_at: Math.floor(Date.now() / 1000),
    };

    // 1. Flip 1 bit in encrypted_item
    const tamperedItemRecord: SharedItemRecord = {
      ...baseRecord,
      encrypted_item: flipOneBitInBase64(baseRecord.encrypted_item),
    };
    await expect(
      decryptSharedItem(tamperedItemRecord, bruno.privateKey, ignacio.publicKey)
    ).rejects.toThrow();

    // 2. Flip 1 bit in encrypted_item_key
    const tamperedKeyRecord: SharedItemRecord = {
      ...baseRecord,
      encrypted_item_key: flipOneBitInBase64(baseRecord.encrypted_item_key),
    };
    await expect(
      decryptSharedItem(tamperedKeyRecord, bruno.privateKey, ignacio.publicKey)
    ).rejects.toThrow();
  });

  it('rejects decryption when attempted with an unauthorized third-party ECDH private key', async () => {
    const ignacio = await generateUserECDHKeyPair();
    const bruno = await generateUserECDHKeyPair();
    const mallory = await generateUserECDHKeyPair();

    const item: VaultItem = {
      id: 'vlt_secret_note',
      type: 'note',
      name: 'Production Root Recovery',
      issuer: 'Revolt Infra',
      account: '',
      secret: '',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      note_data: {
        title: 'Production Root Recovery',
        content_markdown: '# Top Secret\nRecovery phrase inside.',
      },
      created_at: Date.now(),
      updated_at: Date.now(),
    };

    const pkg = await encryptSharedItem(item, ignacio.privateKey, bruno.publicKey);
    const record: SharedItemRecord = {
      id: 'shi_note_test',
      owner_username: 'ignacio',
      source_item_id: pkg.source_item_id,
      encrypted_item: pkg.encrypted_item,
      item_iv: pkg.item_iv,
      encrypted_item_key: pkg.encrypted_item_key,
      key_iv: pkg.key_iv,
      permissions: 'read',
      version: 1,
      created_at: Math.floor(Date.now() / 1000),
    };

    // Mallory tries to decrypt using her own private key
    await expect(
      decryptSharedItem(record, mallory.privateKey, ignacio.publicKey)
    ).rejects.toThrow();
  });
});
