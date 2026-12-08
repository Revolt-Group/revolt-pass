import { describe, it, expect } from 'vitest';
import {
  exportEncryptedBackup,
  exportPlaintextBackup,
  detectBackupFormat,
  importEncryptedBackup,
  importPlaintextBackup,
  mergeVaultItems,
} from './backup';
import { deriveMasterKey, generateSalt } from '../crypto/kdf';
import type { VaultItem } from '../../types/vault';

const mockItems: VaultItem[] = [
  {
    id: 'acc-1',
    type: 'totp',
    issuer: 'GitHub',
    account: 'octocat@github.com',
    secret: 'JBSWY3DPEHPK3PXP',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    tags: ['dev'],
    pinned: true,
    recovery_codes: [{ code: 'REC-1111-2222', used: false }, { code: 'REC-3333-4444', used: false }],
    created_at: 1700000000,
    updated_at: 1700000000,
  },
  {
    id: 'acc-2',
    type: 'totp',
    issuer: 'Google',
    account: 'user@gmail.com',
    secret: 'KRUGS4ZANFZSAYJA',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    tags: ['personal'],
    pinned: false,
    recovery_codes: [],
    created_at: 1700001000,
    updated_at: 1700001000,
  },
];

describe('backup module', () => {
  it('exports and imports encrypted backup with AES-GCM-256 successfully', async () => {
    const salt = generateSalt();
    const saltBase64 = btoa(String.fromCharCode(...salt));
    const masterKey = await deriveMasterKey('TestMasterPassword123!', salt, 1000);

    const encryptedJson = await exportEncryptedBackup(mockItems, masterKey, saltBase64);
    expect(detectBackupFormat(encryptedJson)).toBe('encrypted');

    const restoredItems = await importEncryptedBackup(encryptedJson, masterKey);
    expect(restoredItems.length).toBe(2);
    expect(restoredItems[0].issuer).toBe('GitHub');
    expect(restoredItems[0].recovery_codes).toEqual([
      { code: 'REC-1111-2222', used: false },
      { code: 'REC-3333-4444', used: false },
    ]);
    expect(restoredItems[1].issuer).toBe('Google');
  });

  it('fails to decrypt encrypted backup with wrong master key', async () => {
    const salt = generateSalt();
    const saltBase64 = btoa(String.fromCharCode(...salt));
    const keyA = await deriveMasterKey('PasswordA', salt, 1000);
    const keyB = await deriveMasterKey('PasswordB', salt, 1000);

    const encryptedJson = await exportEncryptedBackup(mockItems, keyA, saltBase64);
    await expect(importEncryptedBackup(encryptedJson, keyB)).rejects.toThrow();
  });

  it('exports and imports plaintext backup', () => {
    const plaintextJson = exportPlaintextBackup(mockItems);
    expect(detectBackupFormat(plaintextJson)).toBe('plaintext');

    const restoredItems = importPlaintextBackup(plaintextJson);
    expect(restoredItems.length).toBe(2);
    expect(restoredItems[0].secret).toBe('JBSWY3DPEHPK3PXP');
  });

  it('correctly merges existing items with imported items', () => {
    const importedItems: VaultItem[] = [
      {
        id: 'acc-2', // Same ID as Google, but updated
        type: 'totp',
        issuer: 'Google Workspace',
        account: 'user@revoltgroup.com.ar',
        secret: 'KRUGS4ZANFZSAYJA',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        tags: ['work'],
        pinned: true,
        recovery_codes: [{ code: 'REC-GOOGLE-999', used: false }],
        created_at: 1700001000,
        updated_at: 1700005000, // Newer timestamp
      },
      {
        id: 'acc-3', // New account
        type: 'totp',
        issuer: 'Cloudflare',
        account: 'admin@revoltgroup.com.ar',
        secret: 'JBSWY3DPEHPK3PXQ',
        algorithm: 'SHA256',
        digits: 6,
        period: 30,
        tags: ['infra'],
        pinned: false,
        recovery_codes: [],
        created_at: 1700003000,
        updated_at: 1700003000,
      },
    ];

    const merged = mergeVaultItems(mockItems, importedItems);
    expect(merged.length).toBe(3); // GitHub, Google (updated), Cloudflare
    const google = merged.find((a) => a.id === 'acc-2');
    expect(google?.issuer).toBe('Google Workspace');
    expect(google?.recovery_codes).toEqual([{ code: 'REC-GOOGLE-999', used: false }]);
  });

  it('preserves recovery codes, notes, and tags when importing through reconciliation engine', async () => {
    const salt = generateSalt();
    const saltBase64 = btoa(String.fromCharCode(...salt));
    const masterKey = await deriveMasterKey('MyPassword123!', salt, 1000);

    // Export vault with recovery codes
    const backupJson = await exportEncryptedBackup(mockItems, masterKey, saltBase64);
    const decrypted = await importEncryptedBackup(backupJson, masterKey);

    // Map to ImportedAccount as BackupModal does
    const converted = decrypted.map((item) => ({
      name: item.account,
      issuer: item.issuer,
      secret: item.secret,
      type: item.type === 'totp' ? ('totp' as const) : ('hotp' as const),
      algorithm: item.algorithm === 'SHA256' ? ('SHA256' as const) : ('SHA1' as const),
      digits: item.digits,
      period: item.period,
      platform: 'unknown' as const,
      recovery_codes: item.recovery_codes,
      notes: item.notes,
      tags: item.tags,
      pinned: item.pinned,
      icon_url: item.icon_url,
      originalVaultItem: item,
    }));

    // Import into an empty vault (new items)
    const { analyzeReconciliation, applyReconciliation } = await import('../importers/reconcile');
    const summary = analyzeReconciliation([], converted);
    const restored = applyReconciliation([], summary, 'keep_existing');

    expect(restored.length).toBe(2);
    const github = restored.find((i) => i.issuer === 'GitHub');
    expect(github?.recovery_codes).toBeDefined();
    expect(github?.recovery_codes?.length).toBe(2);
    expect(github?.recovery_codes?.[0].code).toBe('REC-1111-2222');
    expect(github?.pinned).toBe(true);
    expect(github?.tags).toEqual(['dev']);
  });

  it('exports, validates, and reconciles all 6 polymorphic VaultItem types (totp, login, card, note, server_key, identity) without data loss', async () => {
    const salt = generateSalt();
    const saltBase64 = btoa(String.fromCharCode(...salt));
    const masterKey = await deriveMasterKey('PolymorphicKey123!', salt, 1000);

    const polyItems: VaultItem[] = [
      ...mockItems,
      {
        id: 'poly-login-1',
        type: 'login',
        issuer: 'GitHub Login',
        account: 'octocat@github.com',
        secret: '',
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
        login_data: {
          username: 'octocat@github.com',
          password: 'SuperSecretPassword!99',
          urls: ['https://github.com/login'],
        },
        folder_id: 'folder-work',
        encrypted_key: 'iv123:cipher456',
        created_at: 1700002000,
        updated_at: 1700002000,
      },
      {
        id: 'poly-card-1',
        type: 'card',
        issuer: 'Visa Black',
        account: 'Juan Perez',
        secret: '',
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
        card_data: {
          cardholder_name: 'Juan Perez',
          card_number: '4111222233334444',
          exp_month: '12',
          exp_year: '29',
          cvv: '999',
        },
        created_at: 1700003000,
        updated_at: 1700003000,
      },
      {
        id: 'poly-note-1',
        type: 'note',
        issuer: 'Recovery Seed Phrase',
        account: 'Nota Segura',
        secret: '',
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
        note_data: {
          title: 'Recovery Seed Phrase',
          content_markdown: 'witch collapse practice feed shame open despair',
        },
        created_at: 1700004000,
        updated_at: 1700004000,
      },
      {
        id: 'poly-ssh-1',
        type: 'server_key',
        issuer: 'Production VPS',
        account: 'root@10.0.0.1',
        secret: '',
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
        server_key_data: {
          host: '10.0.0.1',
          port: 2222,
          username: 'root',
          private_key: '-----BEGIN OPENSSH PRIVATE KEY-----',
          api_token: 'tok_live_12345',
        },
        created_at: 1700005000,
        updated_at: 1700005000,
      },
      {
        id: 'poly-id-1',
        type: 'identity',
        issuer: 'Pasaporte Argentino',
        account: 'Juan Perez',
        secret: '',
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
        identity_data: {
          first_name: 'Juan',
          last_name: 'Perez',
          id_number: '35111222',
          passport_number: 'AAG999888',
        },
        created_at: 1700006000,
        updated_at: 1700006000,
      },
    ];

    const encryptedJson = await exportEncryptedBackup(polyItems, masterKey, saltBase64);
    const decrypted = await importEncryptedBackup(encryptedJson, masterKey);
    expect(decrypted).toHaveLength(7);

    const converted = decrypted.map((item) => ({
      name: item.account,
      issuer: item.issuer,
      secret: item.secret,
      type: item.type === 'totp' ? ('totp' as const) : ('hotp' as const),
      algorithm: item.algorithm === 'SHA256' ? ('SHA256' as const) : ('SHA1' as const),
      digits: item.digits,
      period: item.period,
      platform: 'unknown' as const,
      recovery_codes: item.recovery_codes,
      notes: item.notes,
      tags: item.tags,
      pinned: item.pinned,
      icon_url: item.icon_url,
      originalVaultItem: item,
    }));

    const { analyzeReconciliation, applyReconciliation } = await import('../importers/reconcile');
    const summary = analyzeReconciliation([], converted);
    expect(summary.newCount).toBe(7);
    expect(summary.duplicateCount).toBe(0);

    const restored = applyReconciliation([], summary, 'keep_existing');
    expect(restored).toHaveLength(7);

    const loginItem = restored.find((i) => i.id === 'poly-login-1');
    expect(loginItem?.type).toBe('login');
    expect(loginItem?.login_data?.password).toBe('SuperSecretPassword!99');
    expect(loginItem?.folder_id).toBe('folder-work');
    expect(loginItem?.encrypted_key).toBe('iv123:cipher456');

    const cardItem = restored.find((i) => i.id === 'poly-card-1');
    expect(cardItem?.type).toBe('card');
    expect(cardItem?.card_data?.card_number).toBe('4111222233334444');

    const noteItem = restored.find((i) => i.id === 'poly-note-1');
    expect(noteItem?.type).toBe('note');
    expect(noteItem?.note_data?.content_markdown).toContain('witch collapse');

    const sshItem = restored.find((i) => i.id === 'poly-ssh-1');
    expect(sshItem?.type).toBe('server_key');
    expect(sshItem?.server_key_data?.port).toBe(2222);

    const idItem = restored.find((i) => i.id === 'poly-id-1');
    expect(idItem?.type).toBe('identity');
    expect(idItem?.identity_data?.passport_number).toBe('AAG999888');
  });

  it('supports cross-salt encrypted backup restoration with backupPassword fallback (v2.6.1)', async () => {
    const oldSalt = generateSalt();
    const oldSaltBase64 = btoa(String.fromCharCode(...oldSalt));
    const newSalt = generateSalt();
    const password = 'CrossSaltMasterPassword!2026';

    const oldKey = await deriveMasterKey(password, oldSalt, { algorithm: 'argon2id', iterations: 3, memorySize: 65536 });
    const differentSessionKey = await deriveMasterKey('DifferentSessionPass!99', newSalt, 1000);

    const backupJson = await exportEncryptedBackup(mockItems, oldKey, oldSaltBase64, 1, 'argon2id');

    // Without backupPassword, decryption with a different session key signals BACKUP_PASSWORD_REQUIRED
    await expect(importEncryptedBackup(backupJson, differentSessionKey)).rejects.toThrow(
      'BACKUP_PASSWORD_REQUIRED'
    );

    // Providing the backup's original master password succeeds via embedded salt + kdf_algorithm
    const recovered = await importEncryptedBackup(backupJson, differentSessionKey, password);
    expect(recovered).toHaveLength(mockItems.length);
    expect(recovered[0].issuer).toBe('GitHub');
  });
});
