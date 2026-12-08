// @vitest-environment node
import { describe, it, expect, beforeEach } from 'vitest';
import type { VaultItem } from '../../types/vault.ts';
import { deriveMasterKeyDirect, generateSalt } from '../crypto/kdf.ts';
import { bytesToBase64, encryptVault } from '../crypto/vault.ts';
import {
  extractRegistrableDomain,
  isSafeAutofillOrigin,
  matchVaultItemsForTabUrl,
} from './domainMatcher.ts';
import {
  MAX_MV3_IDLE_LOCK_MINUTES,
  MV3_AUTOLOCK_ALARM_NAME,
  Mv3SessionManager,
  syncRemoteVaultSnapshot,
  type EncryptedVaultSnapshot,
  type ExtensionAlarmsAdapter,
  type ExtensionSessionStorageAdapter,
} from './mv3SessionManager.ts';
import {
  createPostSubmitTotpContinuation,
  isContinuationValidForUrl,
  POST_SUBMIT_TOTP_TTL_MS,
} from './autofillEngine.ts';

class MockAlarms implements ExtensionAlarmsAdapter {
  public scheduled = new Map<string, { delayInMinutes: number }>();

  create(name: string, alarmInfo: { delayInMinutes: number }): void {
    this.scheduled.set(name, alarmInfo);
  }

  clear(name: string): Promise<boolean> {
    const existed = this.scheduled.delete(name);
    return Promise.resolve(existed);
  }
}

class MockSessionStorage implements ExtensionSessionStorageAdapter {
  private store = new Map<string, unknown>();

  async get(keys: string[]): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = {};
    for (const k of keys) {
      if (this.store.has(k)) {
        out[k] = this.store.get(k);
      }
    }
    return out;
  }

  async set(items: Record<string, unknown>): Promise<void> {
    for (const [k, v] of Object.entries(items)) {
      this.store.set(k, v);
    }
  }

  async remove(keys: string[]): Promise<void> {
    for (const k of keys) {
      this.store.delete(k);
    }
  }
}

const SAMPLE_ITEMS: VaultItem[] = [
  {
    id: 'item-github',
    type: 'login',
    issuer: 'GitHub',
    account: 'dev@revolt.org',
    secret: 'JBSWY3DPEHPK3PXP',
    digits: 6,
    period: 30,
    algorithm: 'SHA1',
    login_data: {
      username: 'dev@revolt.org',
      password: 'gh-secret-password-123',
      urls: ['https://github.com/login'],
      totp_seed: 'JBSWY3DPEHPK3PXP',
    },
    created_at: 1700000000,
    updated_at: 1700000000,
  },
  {
    id: 'item-afip',
    type: 'login',
    issuer: 'ARCA / AFIP',
    account: '20123456789',
    secret: '',
    digits: 6,
    period: 30,
    algorithm: 'SHA1',
    login_data: {
      username: '20123456789',
      password: 'afip-clave-fiscal',
      urls: ['https://auth.afip.gob.ar/contribuyente_/login.xhtml'],
    },
    created_at: 1700000000,
    updated_at: 1700000000,
  },
  {
    id: 'item-aws-totp',
    type: 'totp',
    issuer: 'amazonaws.com',
    account: 'prod-root',
    secret: 'JBSWY3DPEHPK3PXP',
    digits: 6,
    period: 30,
    algorithm: 'SHA1',
    created_at: 1700000000,
    updated_at: 1700000000,
  },
  {
    id: 'item-card',
    type: 'card',
    issuer: 'Visa Corporate',
    account: '4111',
    secret: '',
    digits: 6,
    period: 30,
    algorithm: 'SHA1',
    card_data: {
      cardholder_name: 'Jane Doe',
      card_number: '4111222233334444',
      exp_month: '12',
      exp_year: '2029',
      cvv: '999',
    },
    created_at: 1700000000,
    updated_at: 1700000000,
  },
];

describe('Milestone v2.1 — Browser Extension MV3 Domain Matcher & Session Manager', () => {
  it('enforces safe autofill origins (HTTPS or explicit localhost only)', () => {
    expect(isSafeAutofillOrigin('https://github.com/login')).toBe(true);
    expect(isSafeAutofillOrigin('http://localhost:5173/auth')).toBe(true);
    expect(isSafeAutofillOrigin('http://127.0.0.1:8787/')).toBe(true);
    expect(isSafeAutofillOrigin('http://github.com/login')).toBe(false);
    expect(isSafeAutofillOrigin('chrome-extension://abcdef/popup.html')).toBe(false);
    expect(isSafeAutofillOrigin('javascript:alert(1)')).toBe(false);
  });

  it('extracts eTLD+1 registrable domains accurately including ccSLDs (.gob.ar, .co.uk)', () => {
    expect(extractRegistrableDomain('login.github.com')).toBe('github.com');
    expect(extractRegistrableDomain('auth.afip.gob.ar')).toBe('afip.gob.ar');
    expect(extractRegistrableDomain('portal.service.gov.uk')).toBe('service.gov.uk');
    expect(extractRegistrableDomain('localhost')).toBe('localhost');
  });

  it('strictly isolates credentials across origins and blocks phishing lookalike domains', () => {
    // Exact host match
    const ghMatches = matchVaultItemsForTabUrl(
      SAMPLE_ITEMS,
      'https://github.com/session'
    );
    expect(ghMatches).toHaveLength(1);
    expect(ghMatches[0].item.id).toBe('item-github');
    expect(ghMatches[0].confidence).toBe('exact_host');

    // Subdomain eTLD+1 match
    const gistMatches = matchVaultItemsForTabUrl(
      SAMPLE_ITEMS,
      'https://gist.github.com/'
    );
    expect(gistMatches).toHaveLength(1);
    expect(gistMatches[0].item.id).toBe('item-github');
    expect(gistMatches[0].confidence).toBe('etld_plus_one');

    // Multi-part ccSLD subdomain match (.gob.ar)
    const afipSubdomainMatches = matchVaultItemsForTabUrl(
      SAMPLE_ITEMS,
      'https://portalcf.cloud.afip.gob.ar/'
    );
    expect(afipSubdomainMatches).toHaveLength(1);
    expect(afipSubdomainMatches[0].item.id).toBe('item-afip');

    // Different `.gob.ar` entity MUST NOT receive AFIP credentials
    const otherGobArMatches = matchVaultItemsForTabUrl(
      SAMPLE_ITEMS,
      'https://mi.anses.gob.ar/'
    );
    expect(otherGobArMatches).toHaveLength(0);

    // Phishing lookalike domain MUST NEVER match
    const phishingMatches = matchVaultItemsForTabUrl(
      SAMPLE_ITEMS,
      'https://github-security-login.com/login'
    );
    expect(phishingMatches).toHaveLength(0);

    // Subdomain prefix attack (`github.com.attacker.org`) MUST NEVER match
    const prefixPhishingMatches = matchVaultItemsForTabUrl(
      SAMPLE_ITEMS,
      'https://github.com.attacker.org/login'
    );
    expect(prefixPhishingMatches).toHaveLength(0);
  });

  describe('Mv3SessionManager lifecycle, 2-minute auto-lock & SW termination recovery', () => {
    let alarms: MockAlarms;
    let sessionStorage: MockSessionStorage;
    let manager: Mv3SessionManager;
    let snapshot: EncryptedVaultSnapshot;
    const masterPassword = 'Correct-Horse-Battery-Staple-99!';

    beforeEach(async () => {
      alarms = new MockAlarms();
      sessionStorage = new MockSessionStorage();
      manager = new Mv3SessionManager(alarms, sessionStorage);

      const saltBytes = generateSalt();
      const saltBase64 = bytesToBase64(saltBytes);
      const masterKey = await deriveMasterKeyDirect(masterPassword, saltBytes, {
        algorithm: 'pbkdf2',
        iterations: 1000,
      });
      const encrypted = await encryptVault(SAMPLE_ITEMS, masterKey);
      snapshot = {
        encrypted_blob: encrypted.encryptedBlob,
        iv: encrypted.iv,
        kdf_salt: saltBase64,
        kdf_iterations: 1000,
        kdf_algorithm: 'pbkdf2',
      };
    });

    it('unlocks independently with Master Password and schedules a strict 2-minute chrome.alarms auto-lock', async () => {
      const unlockRes = await manager.unlockWithMasterPassword(
        masterPassword,
        snapshot
      );
      expect(unlockRes.ok).toBe(true);
      expect(unlockRes.status).toBe('UNLOCKED');

      const alarm = alarms.scheduled.get(MV3_AUTOLOCK_ALARM_NAME);
      expect(alarm).toBeDefined();
      expect(alarm?.delayInMinutes).toBe(MAX_MV3_IDLE_LOCK_MINUTES);
      expect(MAX_MV3_IDLE_LOCK_MINUTES).toBe(2);

      // Firing the alarm locks the vault immediately
      await manager.handleAlarm(MV3_AUTOLOCK_ALARM_NAME);
      const statusAfterAlarm = await manager.getStatus();
      expect(statusAfterAlarm.status).toBe('LOCKED');
    });

    it('never fails silently when Service Worker is terminated while unlocked (returns LOCKED_REAUTH_REQUIRED)', async () => {
      await manager.unlockWithMasterPassword(masterPassword, snapshot);

      // Browser terminates idle MV3 Service Worker (volatile RAM wiped, sessionStorage survives)
      manager.simulateServiceWorkerTermination();

      const status = await manager.getStatus();
      expect(status.status).toBe('LOCKED_REAUTH_REQUIRED');

      const credsAttempt = await manager.getCredentialsForTab(
        'https://github.com/login'
      );
      expect(credsAttempt.ok).toBe(false);
      if (!credsAttempt.ok) {
        expect(credsAttempt.status).toBe('LOCKED_REAUTH_REQUIRED');
        expect(credsAttempt.errorCode).toBe('SW_TERMINATED_REAUTH_REQUIRED');
      }
    });

    it('blocks cross-origin iframe credential requests and generates live 6-digit TOTP only for authorized domain items', async () => {
      await manager.unlockWithMasterPassword(masterPassword, snapshot);

      // Malicious cross-origin iframe attempting to request github.com credentials
      const crossOriginAttempt = await manager.getCredentialsForTab(
        'https://github.com/login',
        'https://evil-tracker.example.net/iframe.html'
      );
      expect(crossOriginAttempt.ok).toBe(false);
      if (!crossOriginAttempt.ok) {
        expect(crossOriginAttempt.errorCode).toBe('CROSS_ORIGIN_MISMATCH');
      }

      // Authorized top-level frame request for github.com
      const validCreds = await manager.getCredentialsForTab(
        'https://github.com/login',
        'https://github.com/login'
      );
      expect(validCreds.ok).toBe(true);
      if (validCreds.ok) {
        expect(validCreds.data).toHaveLength(1);
        expect(validCreds.data[0].id).toBe('item-github');
      }

      // Generate live 6-digit TOTP for github.com
      const totpRes = await manager.generateTotpForTabItem(
        'item-github',
        'https://github.com/sessions/two-factor',
        'https://github.com/sessions/two-factor'
      );
      expect(totpRes.ok).toBe(true);
      if (totpRes.ok) {
        expect(totpRes.data.code).toMatch(/^\d{6}$/);
      }

      // Attempting to generate GitHub TOTP from a different tab origin is rejected
      const unauthorizedTotp = await manager.generateTotpForTabItem(
        'item-github',
        'https://auth.afip.gob.ar/login'
      );
      expect(unauthorizedTotp.ok).toBe(false);
      if (!unauthorizedTotp.ok) {
        expect(unauthorizedTotp.errorCode).toBe('ITEM_NOT_FOUND_OR_UNAUTHORIZED');
      }
    });
  });

  describe('Post-Submit 2FA Continuation isolation', () => {
    it('validates continuation strictly by origin and 60s TTL', () => {
      const now = 1_700_000_000_000;
      const cont = createPostSubmitTotpContinuation(
        'https://github.com/login',
        'item-github',
        now
      );
      expect(cont).not.toBeNull();

      // Same origin within TTL -> valid
      expect(
        isContinuationValidForUrl(
          cont,
          'https://github.com/sessions/two-factor',
          now + 5_000
        )
      ).toBe(true);

      // Different origin -> rejected
      expect(
        isContinuationValidForUrl(
          cont,
          'https://attacker.com/sessions/two-factor',
          now + 5_000
        )
      ).toBe(false);

      // Expired TTL -> rejected
      expect(
        isContinuationValidForUrl(
          cont,
          'https://github.com/sessions/two-factor',
          now + POST_SUBMIT_TOTP_TTL_MS + 1
        )
      ).toBe(false);
    });
  });

  describe('Extension PIN key wrapping & Zero-Knowledge Remote Sync (v2.5.1)', () => {
    it('wraps active MasterKey with a quick PIN and unlocks after lock while rejecting wrong PINs', async () => {
      const salt = generateSalt();
      const masterPassword = 'correct-horse-battery-staple!';
      const key = await deriveMasterKeyDirect(masterPassword, salt, {
        algorithm: 'pbkdf2',
        iterations: 1000,
      });
      const encrypted = await encryptVault(SAMPLE_ITEMS, key);
      const pinSnapshot: EncryptedVaultSnapshot = {
        encrypted_blob: encrypted.encryptedBlob,
        iv: encrypted.iv,
        kdf_salt: bytesToBase64(salt),
        kdf_algorithm: 'pbkdf2',
        kdf_iterations: 1000,
      };

      const alarms = new MockAlarms();
      const storage = new MockSessionStorage();
      const manager = new Mv3SessionManager(alarms, storage);

      // Must unlock first before configuring PIN
      const lockedSetup = await manager.wrapActiveMasterKeyWithPin('1234');
      expect(lockedSetup.ok).toBe(false);

      await manager.unlockWithMasterPassword(masterPassword, pinSnapshot);

      // Rejects PIN < 4 chars
      const shortPin = await manager.wrapActiveMasterKeyWithPin('12');
      expect(shortPin.ok).toBe(false);

      const pinRes = await manager.wrapActiveMasterKeyWithPin('246810');
      expect(pinRes.ok).toBe(true);
      if (!pinRes.ok) throw new Error('Expected PIN setup success');

      // Lock & unlock with wrong PIN -> INVALID_CREDENTIALS
      await manager.lock();
      const wrongPin = await manager.unlockWithPin('999999', pinRes.data, pinSnapshot);
      expect(wrongPin.ok).toBe(false);
      if (!wrongPin.ok) {
        expect(wrongPin.errorCode).toBe('INVALID_CREDENTIALS');
      }

      // Unlock with valid PIN
      const rightPin = await manager.unlockWithPin('246810', pinRes.data, pinSnapshot);
      expect(rightPin.ok).toBe(true);
      if (rightPin.ok) {
        expect(rightPin.data.itemCount).toBe(SAMPLE_ITEMS.length);
      }
    });

    it('rejects insecure HTTP remote instances and authenticates HTTPS remote sync via ADR-020 auth_key', async () => {
      const alarms = new MockAlarms();
      const storage = new MockSessionStorage();
      const manager = new Mv3SessionManager(alarms, storage);

      // 1. Plaintext HTTP origin is rejected before network I/O
      const insecureRes = await manager.syncAndUnlockRemoteVault({
        instanceUrl: 'http://vault.example.com',
        username: 'alice',
        masterPassword: 'password-123456',
      });
      expect(insecureRes.ok).toBe(false);
      if (!insecureRes.ok) {
        expect(insecureRes.errorCode).toBe('INSECURE_ORIGIN');
      }

      // 2. Valid HTTPS remote flow derives auth_key != masterPassword and unlocks vault
      const salt = generateSalt();
      const masterPassword = 'Extension-Sync-Password-2026!';
      const key = await deriveMasterKeyDirect(masterPassword, salt, {
        algorithm: 'pbkdf2',
        iterations: 600_000,
      });
      const encrypted = await encryptVault(SAMPLE_ITEMS, key);

      const calls: Array<{ url: string; headers?: HeadersInit; body?: unknown }> = [];
      const mockFetch = async (input: string, init?: RequestInit) => {
        const parsedBody =
          typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : undefined;
        calls.push({ url: input, headers: init?.headers, body: parsedBody });

        if (input.includes('/api/auth/salt')) {
          return new Response(
            JSON.stringify({
              success: true,
              data: {
                user_id: 'usr_ext_1',
                kdf_salt: bytesToBase64(salt),
                kdf_algorithm: 'pbkdf2',
              },
            }),
            { status: 200 }
          );
        }
        if (input.includes('/api/auth/session')) {
          return new Response(
            JSON.stringify({
              success: true,
              data: {
                session_token: 'tok_ext_valid',
                verifier_enrolled: true,
              },
            }),
            { status: 200 }
          );
        }
        if (input.includes('/api/vault')) {
          return new Response(
            JSON.stringify({
              success: true,
              data: {
                encrypted_blob: encrypted.encryptedBlob,
                iv: encrypted.iv,
              },
            }),
            { status: 200 }
          );
        }
        return new Response('{}', { status: 404 });
      };

      const synced = await syncRemoteVaultSnapshot(
        {
          instanceUrl: 'https://vault.revolt.org/',
          username: 'alice',
          masterPassword,
        },
        mockFetch
      );
      expect(synced.userId).toBe('usr_ext_1');
      expect(synced.items).toHaveLength(SAMPLE_ITEMS.length);

      const sessionCall = calls.find((c) => c.url.includes('/api/auth/session'));
      expect(sessionCall).toBeDefined();
      const sentBody = sessionCall?.body as { auth_key?: string } | undefined;
      expect(typeof sentBody?.auth_key).toBe('string');
      expect(sentBody?.auth_key).toHaveLength(44);
      expect(sentBody?.auth_key).not.toBe(masterPassword);

      const vaultCall = calls.find((c) => c.url.includes('/api/vault'));
      expect(vaultCall?.headers).toEqual({
        'X-User-Id': 'usr_ext_1',
        'X-Session-Token': 'tok_ext_valid',
      });

      // 3. Session rejection (401) maps to AUTH_ERROR
      const rejectFetch = async (input: string) => {
        if (input.includes('/api/auth/salt')) {
          return new Response(
            JSON.stringify({
              success: true,
              data: { user_id: 'usr_ext_1', kdf_salt: bytesToBase64(salt), kdf_algorithm: 'pbkdf2' },
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({ success: false }), { status: 401 });
      };
      const authFail = await manager.syncAndUnlockRemoteVault(
        {
          instanceUrl: 'https://vault.revolt.org',
          username: 'alice',
          masterPassword,
        },
        rejectFetch
      );
      expect(authFail.ok).toBe(false);
      if (!authFail.ok) {
        expect(authFail.errorCode).toBe('AUTH_ERROR');
      }
    });

    it('isolates multi-tenant public suffixes (workers.dev / github.io) and enforces 5-attempt PIN lockout (v2.6.1)', async () => {
      // Multi-tenant PaaS suffixes must NOT share eTLD+1 across tenants
      const tenantVault: VaultItem[] = [
        {
          id: 'item-victim-worker',
          type: 'login',
          issuer: 'VictimApp',
          account: 'admin@victim.test',
          secret: '',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          login_data: {
            username: 'admin@victim.test',
            password: 'VictimPassword!1',
            urls: ['https://victim.workers.dev/login'],
          },
          created_at: 1000,
          updated_at: 1000,
        },
      ];

      expect(matchVaultItemsForTabUrl(tenantVault, 'https://victim.workers.dev/login')).toHaveLength(1);
      expect(matchVaultItemsForTabUrl(tenantVault, 'https://attacker.workers.dev/login')).toHaveLength(0);

      // 5 consecutive wrong PIN attempts trigger PIN_LOCKED_OUT
      const salt = generateSalt();
      const masterPassword = 'Lockout-Test-Password-2026!';
      const key = await deriveMasterKeyDirect(masterPassword, salt, {
        algorithm: 'pbkdf2',
        iterations: 1000,
      });
      const encrypted = await encryptVault(SAMPLE_ITEMS, key);
      const snap: EncryptedVaultSnapshot = {
        encrypted_blob: encrypted.encryptedBlob,
        iv: encrypted.iv,
        kdf_salt: bytesToBase64(salt),
        kdf_algorithm: 'pbkdf2',
        kdf_iterations: 1000,
      };

      const alarms = new MockAlarms();
      const storage = new MockSessionStorage();
      const manager = new Mv3SessionManager(alarms, storage);
      await manager.unlockWithMasterPassword(masterPassword, snap);
      const pinPkg = await manager.wrapActiveMasterKeyWithPin('135790');
      expect(pinPkg.ok).toBe(true);
      if (!pinPkg.ok) return;

      // Also verify searchUnlockedItems while unlocked
      const searchRes = await manager.searchUnlockedItems('github');
      expect(searchRes.ok).toBe(true);
      if (searchRes.ok) {
        expect(searchRes.data.some((it) => it.id === 'item-github')).toBe(true);
      }

      await manager.lock();
      for (let attempt = 0; attempt < 4; attempt++) {
        const res = await manager.unlockWithPin('000000', pinPkg.data, snap);
        expect(res.ok).toBe(false);
        if (!res.ok) expect(res.errorCode).toBe('INVALID_CREDENTIALS');
      }
      const fifth = await manager.unlockWithPin('000000', pinPkg.data, snap);
      expect(fifth.ok).toBe(false);
      if (!fifth.ok) {
        expect(fifth.errorCode).toBe('PIN_LOCKED_OUT');
      }
    }, 15_000);
  });
});
