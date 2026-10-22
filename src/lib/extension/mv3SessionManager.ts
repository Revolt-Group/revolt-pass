/**
 * Revolt Pass - Browser Extension Manifest V3 Session & Security Manager (Milestone v2.1 / ADR-018)
 *
 * Manages volatile cryptographic session state inside the MV3 Background Service Worker:
 * 1. MasterKey and decrypted VaultItems live strictly in Service Worker volatile RAM.
 * 2. Strict 2-minute inactivity auto-lock (`MAX_MV3_IDLE_LOCK_MINUTES = 2`) via `chrome.alarms`
 *    so the vault locks deterministically BEFORE the browser terminates the idle SW (~5 min).
 * 3. Non-silent SW Termination Recovery: records a non-sensitive boolean marker in
 *    `chrome.storage.session` when unlocked. If the browser terminates the SW while unlocked,
 *    the next request detects `masterKey === null` + marker === true and explicitly returns
 *    `LOCKED_REAUTH_REQUIRED` instead of failing silently.
 * 4. Independent Extension Unlock (Master Password or local PIN/WebAuthn wrapped key)
 *    decoupled from any open PWA tab.
 */

import type { VaultItem } from '../../types/vault.ts';
import { generateTotp, getTotpRemainingSeconds } from '../crypto/totp.ts';
import { base64ToBytes, decryptVault } from '../crypto/vault.ts';
import { deriveMasterKeyDirect, type KdfAlgorithm } from '../crypto/kdf.ts';
import {
  isSafeAutofillOrigin,
  matchVaultItemsForTabUrl,
  type DomainMatchResult,
} from './domainMatcher.ts';

export const MV3_AUTOLOCK_ALARM_NAME = 'revolt_pass_mv3_autolock';
export const MAX_MV3_IDLE_LOCK_MINUTES = 2;
export const MAX_MV3_IDLE_LOCK_MS = MAX_MV3_IDLE_LOCK_MINUTES * 60 * 1000;

export type ExtensionVaultStatus =
  | 'UNLOCKED'
  | 'LOCKED'
  | 'LOCKED_REAUTH_REQUIRED';

export interface ExtensionAlarmsAdapter {
  create(name: string, alarmInfo: { delayInMinutes: number }): void | Promise<void>;
  clear(name: string): Promise<boolean> | void;
}

export interface ExtensionSessionStorageAdapter {
  get(keys: string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string[]): Promise<void>;
}

export interface EncryptedVaultSnapshot {
  encrypted_blob: string;
  iv: string;
  kdf_salt: string;
  kdf_iterations?: number;
  kdf_algorithm?: KdfAlgorithm;
}

export interface PinWrappedKeyRecord {
  encryptedRawKeyBase64: string;
  ivBase64: string;
  pinSaltBase64: string;
}

export interface MatchedCredentialDTO {
  id: string;
  issuer: string;
  account: string;
  type: 'login' | 'totp';
  username?: string;
  password?: string;
  hasTotp: boolean;
  confidence: DomainMatchResult['confidence'];
  registrableDomain: string;
}

export type ExtensionResponse<T = unknown> =
  | {
      ok: true;
      status: ExtensionVaultStatus;
      data: T;
    }
  | {
      ok: false;
      status: ExtensionVaultStatus;
      errorCode:
        | 'LOCKED'
        | 'SW_TERMINATED_REAUTH_REQUIRED'
        | 'INSECURE_ORIGIN'
        | 'CROSS_ORIGIN_MISMATCH'
        | 'INVALID_CREDENTIALS'
        | 'ITEM_NOT_FOUND_OR_UNAUTHORIZED';
      message: string;
    };

const SESSION_MARKER_KEY = 'revolt_mv3_was_unlocked';

export class Mv3SessionManager {
  private masterKey: CryptoKey | null = null;
  private unlockedItems: VaultItem[] = [];
  private lastActivityAt = 0;
  private readonly alarms: ExtensionAlarmsAdapter;
  private readonly sessionStorage: ExtensionSessionStorageAdapter;

  constructor(
    alarms: ExtensionAlarmsAdapter,
    sessionStorage: ExtensionSessionStorageAdapter
  ) {
    this.alarms = alarms;
    this.sessionStorage = sessionStorage;
  }

  /**
   * Checks current session status and enforces the 2-minute inactivity timeout.
   * Detects if the Service Worker was terminated by the browser while unlocked.
   */
  async getStatus(): Promise<{
    status: ExtensionVaultStatus;
    itemCount: number;
    remainingIdleMs: number;
  }> {
    if (this.masterKey !== null) {
      const elapsed = Date.now() - this.lastActivityAt;
      if (elapsed >= MAX_MV3_IDLE_LOCK_MS) {
        await this.lock();
        return { status: 'LOCKED', itemCount: 0, remainingIdleMs: 0 };
      }
      return {
        status: 'UNLOCKED',
        itemCount: this.unlockedItems.length,
        remainingIdleMs: Math.max(0, MAX_MV3_IDLE_LOCK_MS - elapsed),
      };
    }

    // MasterKey is null in RAM — check if SW was terminated while previously unlocked
    const stored = await this.sessionStorage.get([SESSION_MARKER_KEY]);
    if (stored[SESSION_MARKER_KEY] === true) {
      return {
        status: 'LOCKED_REAUTH_REQUIRED',
        itemCount: 0,
        remainingIdleMs: 0,
      };
    }

    return { status: 'LOCKED', itemCount: 0, remainingIdleMs: 0 };
  }

  /**
   * Independent unlock using Master Password and encrypted vault snapshot.
   * Does not require an open PWA tab.
   */
  async unlockWithMasterPassword(
    masterPassword: string,
    snapshot: EncryptedVaultSnapshot
  ): Promise<ExtensionResponse<{ itemCount: number }>> {
    try {
      const saltBytes = base64ToBytes(snapshot.kdf_salt);
      const masterKey = await deriveMasterKeyDirect(masterPassword, saltBytes, {
        algorithm: snapshot.kdf_algorithm ?? 'pbkdf2',
        iterations: snapshot.kdf_iterations ?? 600000,
      });
      const items = await decryptVault(
        snapshot.encrypted_blob,
        snapshot.iv,
        masterKey
      );

      await this.setUnlockedSession(masterKey, items);
      return {
        ok: true,
        status: 'UNLOCKED',
        data: { itemCount: items.length },
      };
    } catch {
      return {
        ok: false,
        status: 'LOCKED',
        errorCode: 'INVALID_CREDENTIALS',
        message: 'Contraseña maestra inválida o bóveda corrupta.',
      };
    }
  }

  /**
   * Independent unlock using a pre-derived CryptoKey (e.g., from WebAuthn or Extension PIN unwrap)
   * and encrypted vault snapshot.
   */
  async unlockWithCryptoKey(
    masterKey: CryptoKey,
    snapshot: Pick<EncryptedVaultSnapshot, 'encrypted_blob' | 'iv'>
  ): Promise<ExtensionResponse<{ itemCount: number }>> {
    try {
      const items = await decryptVault(
        snapshot.encrypted_blob,
        snapshot.iv,
        masterKey
      );
      await this.setUnlockedSession(masterKey, items);
      return {
        ok: true,
        status: 'UNLOCKED',
        data: { itemCount: items.length },
      };
    } catch {
      return {
        ok: false,
        status: 'LOCKED',
        errorCode: 'INVALID_CREDENTIALS',
        message: 'No se pudo descifrar la bóveda con la credencial local.',
      };
    }
  }

  /**
   * Sets the volatile session in RAM, records the SW termination detection flag,
   * and arms the 2-minute `chrome.alarms` auto-lock timer.
   */
  private async setUnlockedSession(
    masterKey: CryptoKey,
    items: VaultItem[]
  ): Promise<void> {
    this.masterKey = masterKey;
    this.unlockedItems = items.filter((item) => !item.deleted_at);
    this.lastActivityAt = Date.now();
    await this.sessionStorage.set({ [SESSION_MARKER_KEY]: true });
    await this.alarms.clear(MV3_AUTOLOCK_ALARM_NAME);
    await this.alarms.create(MV3_AUTOLOCK_ALARM_NAME, {
      delayInMinutes: MAX_MV3_IDLE_LOCK_MINUTES,
    });
  }

  /**
   * Refreshes the 2-minute inactivity timer on legitimate user interaction.
   */
  private async touchActivity(): Promise<void> {
    this.lastActivityAt = Date.now();
    await this.alarms.clear(MV3_AUTOLOCK_ALARM_NAME);
    await this.alarms.create(MV3_AUTOLOCK_ALARM_NAME, {
      delayInMinutes: MAX_MV3_IDLE_LOCK_MINUTES,
    });
  }

  /**
   * Purges MasterKey and decrypted items from RAM immediately and clears the session marker.
   */
  async lock(): Promise<void> {
    this.masterKey = null;
    this.unlockedItems = [];
    this.lastActivityAt = 0;
    await this.sessionStorage.remove([SESSION_MARKER_KEY]);
    await this.alarms.clear(MV3_AUTOLOCK_ALARM_NAME);
  }

  /**
   * Simulates browser termination of the idle MV3 Service Worker (wipes volatile RAM
   * while `chrome.storage.session` persists across SW restarts within the browser session).
   */
  simulateServiceWorkerTermination(): void {
    this.masterKey = null;
    this.unlockedItems = [];
    this.lastActivityAt = 0;
  }

  /**
   * Handles the `chrome.alarms.onAlarm` callback for `MV3_AUTOLOCK_ALARM_NAME`.
   */
  async handleAlarm(alarmName: string): Promise<boolean> {
    if (alarmName === MV3_AUTOLOCK_ALARM_NAME) {
      await this.lock();
      return true;
    }
    return false;
  }

  /**
   * Returns credentials strictly filtered for the requesting tab's origin.
   * Enforces cross-origin isolation by verifying `requestedTabUrl` against `senderFrameUrl`.
   */
  async getCredentialsForTab(
    requestedTabUrl: string,
    senderFrameUrl?: string
  ): Promise<ExtensionResponse<MatchedCredentialDTO[]>> {
    // 1. Check session status (detects SW termination or inactivity timeout)
    const statusInfo = await this.getStatus();
    if (statusInfo.status === 'LOCKED_REAUTH_REQUIRED') {
      return {
        ok: false,
        status: 'LOCKED_REAUTH_REQUIRED',
        errorCode: 'SW_TERMINATED_REAUTH_REQUIRED',
        message:
          'El Service Worker fue suspendido por el navegador. Por seguridad, volvé a desbloquear Revolt Pass.',
      };
    }
    if (statusInfo.status !== 'UNLOCKED') {
      return {
        ok: false,
        status: 'LOCKED',
        errorCode: 'LOCKED',
        message: 'La bóveda está bloqueada.',
      };
    }

    // 2. Verify safe autofill origin (HTTPS or localhost)
    if (!isSafeAutofillOrigin(requestedTabUrl)) {
      return {
        ok: false,
        status: 'UNLOCKED',
        errorCode: 'INSECURE_ORIGIN',
        message: 'Autocompletado deshabilitado en orígenes no seguros (HTTP).',
      };
    }

    // 3. Cross-origin isolation check: if a content script frame URL is present,
    // its origin MUST match the requestedTabUrl origin (blocks compromised cross-origin iframes)
    if (senderFrameUrl) {
      try {
        const tabOrigin = new URL(requestedTabUrl).origin;
        const senderOrigin = new URL(senderFrameUrl).origin;
        if (tabOrigin !== senderOrigin) {
          return {
            ok: false,
            status: 'UNLOCKED',
            errorCode: 'CROSS_ORIGIN_MISMATCH',
            message:
              'Bloqueado por aislamiento de origen cruzado (Cross-Origin Frame Mismatch).',
          };
        }
      } catch {
        return {
          ok: false,
          status: 'UNLOCKED',
          errorCode: 'CROSS_ORIGIN_MISMATCH',
          message: 'URL de origen del remitente inválida.',
        };
      }
    }

    await this.touchActivity();

    // 4. Match vault items strictly by origin / eTLD+1
    const matches = matchVaultItemsForTabUrl(this.unlockedItems, requestedTabUrl);
    const dtos: MatchedCredentialDTO[] = matches.map((m) => {
      const itemType = m.item.type === 'login' ? 'login' : 'totp';
      const hasTotp = Boolean(
        (m.item.secret && m.item.secret.trim()) ||
          (m.item.login_data?.totp_seed && m.item.login_data.totp_seed.trim())
      );
      return {
        id: m.item.id,
        issuer: m.item.issuer,
        account: m.item.account,
        type: itemType,
        username: m.item.login_data?.username || m.item.account,
        password: m.item.login_data?.password,
        hasTotp,
        confidence: m.confidence,
        registrableDomain: m.registrableDomain,
      };
    });

    return {
      ok: true,
      status: 'UNLOCKED',
      data: dtos,
    };
  }

  /**
   * Generates the live 6-digit TOTP token for a matched item after form submission
   * or user request, strictly validating that the item belongs to the active tab's domain.
   */
  async generateTotpForTabItem(
    itemId: string,
    requestedTabUrl: string,
    senderFrameUrl?: string
  ): Promise<ExtensionResponse<{ code: string; period: number; remainingSeconds: number }>> {
    const credsResult = await this.getCredentialsForTab(
      requestedTabUrl,
      senderFrameUrl
    );
    if (!credsResult.ok) {
      return credsResult;
    }

    const allowedIds = new Set(credsResult.data.map((c) => c.id));
    if (!allowedIds.has(itemId)) {
      return {
        ok: false,
        status: 'UNLOCKED',
        errorCode: 'ITEM_NOT_FOUND_OR_UNAUTHORIZED',
        message: 'El ítem solicitado no pertenece al dominio de la pestaña activa.',
      };
    }

    const item = this.unlockedItems.find((i) => i.id === itemId);
    if (!item) {
      return {
        ok: false,
        status: 'UNLOCKED',
        errorCode: 'ITEM_NOT_FOUND_OR_UNAUTHORIZED',
        message: 'Ítem no encontrado.',
      };
    }

    const secret =
      item.login_data?.totp_seed?.trim() || item.secret?.trim() || '';
    if (!secret) {
      return {
        ok: false,
        status: 'UNLOCKED',
        errorCode: 'ITEM_NOT_FOUND_OR_UNAUTHORIZED',
        message: 'Este ítem no posee semilla TOTP configurada.',
      };
    }

    const period = item.period || 30;
    const digits = item.digits || 6;
    const algorithm = item.algorithm || 'SHA1';
    const code = await generateTotp(secret, {
      period,
      digits,
      algorithm,
    });
    const remainingSeconds = getTotpRemainingSeconds(period);

    return {
      ok: true,
      status: 'UNLOCKED',
      data: {
        code,
        period,
        remainingSeconds,
      },
    };
  }
}
