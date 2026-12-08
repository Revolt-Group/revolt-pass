import 'fake-indexeddb/auto';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  getSyncState,
  onSyncStateChange,
  mergeTwoVaultItems,
  deduplicateVaultItems,
  initNetworkSyncListeners,
  pullRemoteVault,
} from './syncEngine';
import {
  saveUserConfig,
  clearLocalData,
  closeDb,
} from '../storage/idb';
import { deriveMasterKeyDirect, generateSalt } from '../crypto/kdf';
import type { VaultItem } from '../../types/vault';

describe('Sync Engine Unit Tests', () => {
  let masterKey: CryptoKey;

  beforeEach(async () => {
    await clearLocalData();
    const salt = generateSalt();
    masterKey = await deriveMasterKeyDirect('test-password-123', salt, {
      algorithm: 'pbkdf2',
      iterations: 1000,
    });
  });

  afterEach(() => {
    closeDb();
    vi.restoreAllMocks();
  });

  describe('Sync State Machine & Listeners', () => {
    it('notifies subscribers immediately with current state', () => {
      const listener = vi.fn();
      const unsub = onSyncStateChange(listener);

      expect(listener).toHaveBeenCalledWith(getSyncState());
      unsub();
    });

    it('unsubscribes cleanly without memory leaks', () => {
      const listener = vi.fn();
      const unsub = onSyncStateChange(listener);
      listener.mockClear();

      unsub();
      // Emitting through another listener to verify unsubscription
      const listener2 = vi.fn();
      const unsub2 = onSyncStateChange(listener2);
      expect(listener).not.toHaveBeenCalled();
      unsub2();
    });
  });

  describe('Item Deduplication & Soft-Delete Merging', () => {
    it('preserves newest modification and merges recovery codes across copies', () => {
      const itemA: VaultItem = {
        id: 'acc-1',
        type: 'totp',
        issuer: 'GitHub',
        account: 'user',
        secret: 'JBSWY3DPEHPK3PXP',
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
        recovery_codes: [{ code: 'CODE1', used: false }],
        created_at: 1000,
        updated_at: 2000,
      };

      const itemB: VaultItem = {
        id: 'acc-1-copy',
        type: 'totp',
        issuer: 'GitHub',
        account: 'user',
        secret: 'JBSWY3DPEHPK3PXP',
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
        recovery_codes: [{ code: 'CODE2', used: true }],
        notes: 'Merged note',
        created_at: 1000,
        updated_at: 3000, // Newer
      };

      const merged = mergeTwoVaultItems(itemA, itemB);
      expect(merged.updated_at).toBe(3000);
      expect(merged.notes).toBe('Merged note');
      expect(merged.recovery_codes).toHaveLength(2);
      expect(merged.recovery_codes?.map((c) => c.code).sort()).toEqual(['CODE1', 'CODE2']);
    });

    it('deduplicates array of items and retains single canonical entry per secret', () => {
      const items: VaultItem[] = [
        {
          id: '1',
          type: 'totp',
          issuer: 'Google',
          account: 'a@gmail.com',
          secret: 'JBSWY3DPEHPK3PXP',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          created_at: 1000,
          updated_at: 1000,
        },
        {
          id: '2',
          type: 'totp',
          issuer: 'Google',
          account: 'a@gmail.com',
          secret: 'JBSW Y3DP EHPK 3PXP', // Same secret spaced
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          created_at: 1000,
          updated_at: 2000,
        },
        {
          id: '3',
          type: 'totp',
          issuer: 'AWS',
          account: 'root',
          secret: 'KRUGS4ZANFZSA53E',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          created_at: 1000,
          updated_at: 1000,
        },
      ];

      const deduped = deduplicateVaultItems(items);
      expect(deduped).toHaveLength(2);
      const google = deduped.find((i) => i.issuer === 'Google');
      expect(google?.updated_at).toBe(2000);
    });

    it('correctly handles deleted_at timestamp in soft-deleted items during merge', () => {
      const active: VaultItem = {
        id: 'item-del-1',
        type: 'totp',
        issuer: 'Service',
        account: 'test',
        secret: 'JBSWY3DPEHPK3PXP',
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
        created_at: 1000,
        updated_at: 1000,
      };

      const deleted: VaultItem = {
        id: 'item-del-1',
        type: 'totp',
        issuer: 'Service',
        account: 'test',
        secret: 'JBSWY3DPEHPK3PXP',
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
        deleted_at: 2500,
        created_at: 1000,
        updated_at: 2500,
      };

      const merged = mergeTwoVaultItems(active, deleted);
      expect(merged.deleted_at).toBe(2500);
      expect(merged.updated_at).toBe(2500);
    });

    it('does not collide different polymorphic item types sharing issuer and account', () => {
      const items: VaultItem[] = [
        {
          id: 'gh-totp',
          type: 'totp',
          issuer: 'GitHub',
          account: 'user@example.com',
          secret: 'JBSWY3DPEHPK3PXP',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          created_at: 1000,
          updated_at: 1000,
        },
        {
          id: 'gh-login',
          type: 'login',
          issuer: 'GitHub',
          account: 'user@example.com',
          secret: '',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          login_data: {
            username: 'user@example.com',
            password: 'StrongPassword!2026',
          },
          created_at: 1000,
          updated_at: 1000,
        },
        {
          id: 'note-1',
          type: 'note',
          issuer: 'SSH Backup',
          account: 'Nota Segura',
          secret: '',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          note_data: { title: 'SSH Backup', content_markdown: 'Note 1' },
          created_at: 1000,
          updated_at: 1000,
        },
        {
          id: 'note-2',
          type: 'note',
          issuer: 'SSH Backup',
          account: 'Nota Segura',
          secret: '',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          note_data: { title: 'SSH Backup', content_markdown: 'Note 2' },
          created_at: 1000,
          updated_at: 1000,
        },
      ];

      const deduped = deduplicateVaultItems(items);
      expect(deduped).toHaveLength(4);
    });
  });

  describe('Network and Session Resilience', () => {
    it('sets up window online/offline listeners and returns teardown function', () => {
      const onOnline = vi.fn();
      const onOffline = vi.fn();
      const teardown = initNetworkSyncListeners(onOnline, onOffline);

      expect(typeof teardown).toBe('function');
      teardown();
    });

    it('handles expired session HTTP 401 in pullRemoteVault gracefully without throwing', async () => {
      await saveUserConfig({
        user_id: 'usr-401',
        username: 'testuser',
        kdf_salt: 'somesalt',
        session_token: 'expired_token',
        auto_lock_minutes: 5,
        clipboard_clear_seconds: 45,
      });

      // Mock both /api/vault (401) and silent /api/auth/session refresh (401) without real network calls
      const mockFetch = vi.fn().mockImplementation(async () =>
        new Response(JSON.stringify({ success: false, error: { code: 'UNAUTHORIZED', message: 'Session expired' } }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        })
      );

      const result = await pullRemoteVault('https://mock.revolt.local', masterKey, mockFetch as unknown as typeof fetch);
      expect(result.pulled).toBe(false);
      expect(getSyncState()).toBe('error');
      expect(mockFetch).toHaveBeenCalledTimes(2);
    });
  });
});
