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
import { base64ToBytes, bytesToBase64, decryptVault, generateIv } from '../crypto/vault.ts';
import { deriveAuthKey, deriveMasterKeyDirect, type KdfAlgorithm } from '../crypto/kdfCore.ts';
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
  version?: number;
  time_drift_offset_ms?: number;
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

export interface RemoteVaultSyncConfig {
  instanceUrl: string;
  username: string;
  masterPassword: string;
}

export interface RemoteVaultSyncResult {
  instanceUrl: string;
  userId: string;
  username: string;
  sessionToken: string;
  timeDriftOffsetMs: number;
  snapshot: EncryptedVaultSnapshot;
  items: VaultItem[];
  masterKey: CryptoKey;
}

export type ExtensionFetchFn = (
  input: string,
  init?: RequestInit
) => Promise<Response>;

const EXTENSION_PIN_PBKDF2_ITERATIONS = 600_000;
export const MAX_PIN_FAILED_ATTEMPTS = 5;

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
        | 'ITEM_NOT_FOUND_OR_UNAUTHORIZED'
        | 'NETWORK_ERROR'
        | 'AUTH_ERROR'
        | 'PIN_NOT_CONFIGURED'
        | 'PIN_LOCKED_OUT'
        | 'UNAUTHORIZED_SENDER';
      message: string;
    };

const SESSION_MARKER_KEY = 'revolt_mv3_was_unlocked';
const PIN_FAIL_COUNT_KEY = 'revolt_mv3_pin_fail_count';

export class Mv3SessionManager {
  private masterKey: CryptoKey | null = null;
  private unlockedItems: VaultItem[] = [];
  private timeDriftOffsetMs = 0;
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
      const resolvedAlgo: KdfAlgorithm = snapshot.kdf_algorithm ?? 'pbkdf2';
      const resolvedIterations =
        snapshot.kdf_iterations ?? (resolvedAlgo === 'argon2id' ? 3 : 600_000);
      const masterKey = await deriveMasterKeyDirect(masterPassword, saltBytes, {
        algorithm: resolvedAlgo,
        iterations: resolvedIterations,
      });
      const items = await decryptVault(
        snapshot.encrypted_blob,
        snapshot.iv,
        masterKey
      );

      this.timeDriftOffsetMs = snapshot.time_drift_offset_ms ?? 0;
      await this.sessionStorage.remove([PIN_FAIL_COUNT_KEY]);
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
    snapshot: Pick<EncryptedVaultSnapshot, 'encrypted_blob' | 'iv' | 'time_drift_offset_ms'>
  ): Promise<ExtensionResponse<{ itemCount: number }>> {
    try {
      const items = await decryptVault(
        snapshot.encrypted_blob,
        snapshot.iv,
        masterKey
      );
      this.timeDriftOffsetMs = snapshot.time_drift_offset_ms ?? 0;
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
      timeDriftOffsetMs: this.timeDriftOffsetMs,
    });
    const remainingSeconds = getTotpRemainingSeconds(period, this.timeDriftOffsetMs);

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

  /**
   * Generates a live TOTP code for any unlocked vault item by ID (popup UI only).
   */
  async generateTotpForItemById(
    itemId: string
  ): Promise<ExtensionResponse<{ code: string; period: number; remainingSeconds: number }>> {
    const statusInfo = await this.getStatus();
    if (statusInfo.status === 'LOCKED_REAUTH_REQUIRED') {
      return {
        ok: false,
        status: 'LOCKED_REAUTH_REQUIRED',
        errorCode: 'SW_TERMINATED_REAUTH_REQUIRED',
        message: 'El Service Worker fue suspendido por el navegador. Volvé a desbloquear Revolt Pass.',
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

    const item = this.unlockedItems.find((i) => i.id === itemId);
    const secret = item?.login_data?.totp_seed?.trim() || item?.secret?.trim() || '';
    if (!item || !secret) {
      return {
        ok: false,
        status: 'UNLOCKED',
        errorCode: 'ITEM_NOT_FOUND_OR_UNAUTHORIZED',
        message: 'Ítem no encontrado o sin semilla TOTP.',
      };
    }

    await this.touchActivity();
    const period = item.period || 30;
    const digits = item.digits || 6;
    const algorithm = item.algorithm || 'SHA1';
    const code = await generateTotp(secret, {
      period,
      digits,
      algorithm,
      timeDriftOffsetMs: this.timeDriftOffsetMs,
    });
    const remainingSeconds = getTotpRemainingSeconds(period, this.timeDriftOffsetMs);

    return {
      ok: true,
      status: 'UNLOCKED',
      data: { code, period, remainingSeconds },
    };
  }

  /**
   * Searches active login/TOTP credentials in volatile RAM (popup UI only).
   */
  async searchUnlockedItems(
    query: string
  ): Promise<ExtensionResponse<MatchedCredentialDTO[]>> {
    const statusInfo = await this.getStatus();
    if (statusInfo.status === 'LOCKED_REAUTH_REQUIRED') {
      return {
        ok: false,
        status: 'LOCKED_REAUTH_REQUIRED',
        errorCode: 'SW_TERMINATED_REAUTH_REQUIRED',
        message: 'El Service Worker fue suspendido. Volvé a desbloquear Revolt Pass.',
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

    await this.touchActivity();
    const q = query.trim().toLowerCase();
    const filtered = this.unlockedItems
      .filter((item) => !item.deleted_at && (item.type === 'login' || item.type === 'totp'))
      .filter((item) => {
        if (!q) return true;
        const haystack = [
          item.issuer,
          item.name,
          item.account,
          item.login_data?.username,
          ...(item.login_data?.urls || []),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        return haystack.includes(q);
      })
      .slice(0, 30);

    const dtos: MatchedCredentialDTO[] = filtered.map((item) => {
      const itemType = item.type === 'login' ? 'login' : 'totp';
      const hasTotp = Boolean(
        (item.secret && item.secret.trim()) ||
          (item.login_data?.totp_seed && item.login_data.totp_seed.trim())
      );
      return {
        id: item.id,
        issuer: item.issuer || item.name || 'Cuenta',
        account: item.account || item.login_data?.username || '',
        type: itemType,
        username: item.login_data?.username || item.account,
        password: item.login_data?.password,
        hasTotp,
        confidence: 'issuer_exact',
        registrableDomain: '',
      };
    });

    return {
      ok: true,
      status: 'UNLOCKED',
      data: dtos,
    };
  }

  /**
   * Refreshes the encrypted vault snapshot from the server using the active MasterKey in RAM
   * (1-click sync without re-entering Master Password).
   */
  async refreshRemoteVaultWithActiveKey(
    params: {
      instanceUrl: string;
      userId: string;
      sessionToken?: string;
      currentSnapshot: EncryptedVaultSnapshot;
    },
    fetchImpl: ExtensionFetchFn = globalThis.fetch.bind(globalThis)
  ): Promise<
    ExtensionResponse<{
      snapshot: EncryptedVaultSnapshot;
      sessionToken: string;
      itemCount: number;
      updated: boolean;
    }>
  > {
    if (!this.masterKey) {
      return {
        ok: false,
        status: 'LOCKED',
        errorCode: 'LOCKED',
        message: 'La bóveda debe estar desbloqueada para sincronizar.',
      };
    }

    const normalizedUrl = params.instanceUrl.trim().replace(/\/+$/, '');
    if (!isSafeAutofillOrigin(normalizedUrl)) {
      return {
        ok: false,
        status: 'UNLOCKED',
        errorCode: 'INSECURE_ORIGIN',
        message: 'URL de instancia inválida.',
      };
    }

    try {
      let activeToken = params.sessionToken || '';
      const timeDriftOffsetMs = await fetchServerTimeDriftMs(normalizedUrl, fetchImpl);
      this.timeDriftOffsetMs = timeDriftOffsetMs;

      const doFetchVault = async (token: string): Promise<Response> => {
        const headers: Record<string, string> = {
          'X-User-Id': params.userId,
          'X-Session-Token': token,
        };
        if (params.currentSnapshot.version) {
          headers['If-None-Match'] = `"v${params.currentSnapshot.version}"`;
        }
        return fetchImpl(`${normalizedUrl}/api/vault`, { method: 'GET', headers });
      };

      let vaultRes = activeToken ? await doFetchVault(activeToken) : new Response(null, { status: 401 });
      if (vaultRes.status === 401) {
        const authKey = await deriveAuthKey(this.masterKey);
        const sesRes = await fetchImpl(`${normalizedUrl}/api/auth/session`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            user_id: params.userId,
            auth_key: authKey,
            device_name: 'Revolt Pass MV3 Extension',
          }),
        });
        if (!sesRes.ok) {
          return {
            ok: false,
            status: 'UNLOCKED',
            errorCode: 'AUTH_ERROR',
            message: `No se pudo renovar la sesión (HTTP ${sesRes.status}).`,
          };
        }
        const sesJson = (await sesRes.json()) as { data?: { session_token?: string } };
        activeToken = sesJson.data?.session_token || '';
        if (!activeToken) {
          return {
            ok: false,
            status: 'UNLOCKED',
            errorCode: 'AUTH_ERROR',
            message: 'Token de sesión ausente.',
          };
        }
        vaultRes = await doFetchVault(activeToken);
      }

      const rotated = vaultRes.headers?.get?.('X-New-Session-Token');
      if (rotated) activeToken = rotated;

      if (vaultRes.status === 304) {
        await this.touchActivity();
        const updatedSnap: EncryptedVaultSnapshot = {
          ...params.currentSnapshot,
          time_drift_offset_ms: timeDriftOffsetMs,
        };
        return {
          ok: true,
          status: 'UNLOCKED',
          data: {
            snapshot: updatedSnap,
            sessionToken: activeToken,
            itemCount: this.unlockedItems.length,
            updated: false,
          },
        };
      }

      if (!vaultRes.ok) {
        return {
          ok: false,
          status: 'UNLOCKED',
          errorCode: 'NETWORK_ERROR',
          message: `Error al sincronizar bóveda (HTTP ${vaultRes.status}).`,
        };
      }

      const vaultJson = (await vaultRes.json()) as {
        data?: { encrypted_blob?: string; iv?: string; version?: number };
      };
      const encryptedBlob = vaultJson.data?.encrypted_blob;
      const iv = vaultJson.data?.iv;
      if (!encryptedBlob || !iv) {
        return {
          ok: false,
          status: 'UNLOCKED',
          errorCode: 'NETWORK_ERROR',
          message: 'Respuesta de bóveda incompleta.',
        };
      }

      const items = await decryptVault(encryptedBlob, iv, this.masterKey);
      await this.setUnlockedSession(this.masterKey, items);
      const nextSnap: EncryptedVaultSnapshot = {
        ...params.currentSnapshot,
        encrypted_blob: encryptedBlob,
        iv,
        version: vaultJson.data?.version ?? params.currentSnapshot.version,
        time_drift_offset_ms: timeDriftOffsetMs,
      };
      return {
        ok: true,
        status: 'UNLOCKED',
        data: {
          snapshot: nextSnap,
          sessionToken: activeToken,
          itemCount: this.unlockedItems.length,
          updated: true,
        },
      };
    } catch {
      return {
        ok: false,
        status: 'UNLOCKED',
        errorCode: 'NETWORK_ERROR',
        message: 'No se pudo conectar con la instancia para sincronizar.',
      };
    }
  }

  /**
   * Wraps the currently unlocked MasterKey with a quick local extension PIN
   * (PBKDF2-SHA256 600k iterations -> AES-256-GCM key wrap).
   */
  async wrapActiveMasterKeyWithPin(
    pin: string
  ): Promise<ExtensionResponse<PinWrappedKeyRecord>> {
    if (!this.masterKey) {
      return {
        ok: false,
        status: 'LOCKED',
        errorCode: 'LOCKED',
        message: 'Desbloqueá la bóveda antes de configurar un PIN.',
      };
    }

    if (pin.trim().length < 4) {
      return {
        ok: false,
        status: 'UNLOCKED',
        errorCode: 'INVALID_CREDENTIALS',
        message: 'El PIN debe tener al menos 4 caracteres.',
      };
    }

    const pinSalt = crypto.getRandomValues(new Uint8Array(16));
    const iv = generateIv();
    const baseKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(pin),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    const wrapKey = await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: pinSalt as unknown as BufferSource,
        iterations: EXTENSION_PIN_PBKDF2_ITERATIONS,
        hash: 'SHA-256',
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['wrapKey']
    );

    const wrappedBuffer = await crypto.subtle.wrapKey(
      'raw',
      this.masterKey,
      wrapKey,
      { name: 'AES-GCM', iv: iv as unknown as BufferSource }
    );

    return {
      ok: true,
      status: 'UNLOCKED',
      data: {
        encryptedRawKeyBase64: bytesToBase64(new Uint8Array(wrappedBuffer)),
        ivBase64: bytesToBase64(iv),
        pinSaltBase64: bytesToBase64(pinSalt),
      },
    };
  }

  /**
   * Unlocks the vault snapshot using a previously configured local extension PIN.
   */
  async unlockWithPin(
    pin: string,
    pinRecord: PinWrappedKeyRecord,
    snapshot: Pick<EncryptedVaultSnapshot, 'encrypted_blob' | 'iv' | 'time_drift_offset_ms'>
  ): Promise<ExtensionResponse<{ itemCount: number }>> {
    try {
      const pinSalt = base64ToBytes(pinRecord.pinSaltBase64);
      const iv = base64ToBytes(pinRecord.ivBase64);
      const wrappedRawKey = base64ToBytes(pinRecord.encryptedRawKeyBase64);

      const baseKey = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(pin),
        'PBKDF2',
        false,
        ['deriveKey']
      );
      const unwrapKey = await crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: pinSalt as unknown as BufferSource,
          iterations: EXTENSION_PIN_PBKDF2_ITERATIONS,
          hash: 'SHA-256',
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['unwrapKey']
      );

      const unwrappedMasterKey = await crypto.subtle.unwrapKey(
        'raw',
        wrappedRawKey as unknown as BufferSource,
        unwrapKey,
        { name: 'AES-GCM', iv: iv as unknown as BufferSource },
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
      );

      await this.sessionStorage.remove([PIN_FAIL_COUNT_KEY]);
      return this.unlockWithCryptoKey(unwrappedMasterKey, snapshot);
    } catch {
      const stored = await this.sessionStorage.get([PIN_FAIL_COUNT_KEY]);
      const attempts = (typeof stored[PIN_FAIL_COUNT_KEY] === 'number' ? stored[PIN_FAIL_COUNT_KEY] : 0) + 1;
      if (attempts >= MAX_PIN_FAILED_ATTEMPTS) {
        await this.sessionStorage.remove([PIN_FAIL_COUNT_KEY]);
        return {
          ok: false,
          status: 'LOCKED',
          errorCode: 'PIN_LOCKED_OUT',
          message:
            'Demasiados intentos de PIN fallidos (5/5). El PIN local fue eliminado por seguridad; desbloqueá con tu Contraseña Maestra.',
        };
      }
      await this.sessionStorage.set({ [PIN_FAIL_COUNT_KEY]: attempts });
      return {
        ok: false,
        status: 'LOCKED',
        errorCode: 'INVALID_CREDENTIALS',
        message: `PIN inválido (${attempts}/${MAX_PIN_FAILED_ATTEMPTS}).`,
      };
    }
  }

  /**
   * Synchronizes the encrypted vault snapshot from a Revolt Pass server via
   * Zero-Knowledge ADR-020 authentication and unlocks it directly in SW RAM.
   */
  async syncAndUnlockRemoteVault(
    config: RemoteVaultSyncConfig,
    fetchImpl?: ExtensionFetchFn
  ): Promise<
    ExtensionResponse<{
      instanceUrl: string;
      userId: string;
      username: string;
      sessionToken: string;
      timeDriftOffsetMs: number;
      snapshot: EncryptedVaultSnapshot;
      itemCount: number;
    }>
  > {
    try {
      const synced = await syncRemoteVaultSnapshot(config, fetchImpl);
      this.timeDriftOffsetMs = synced.timeDriftOffsetMs;
      await this.sessionStorage.remove([PIN_FAIL_COUNT_KEY]);
      await this.setUnlockedSession(synced.masterKey, synced.items);
      return {
        ok: true,
        status: 'UNLOCKED',
        data: {
          instanceUrl: synced.instanceUrl,
          userId: synced.userId,
          username: synced.username,
          sessionToken: synced.sessionToken,
          timeDriftOffsetMs: synced.timeDriftOffsetMs,
          snapshot: synced.snapshot,
          itemCount: synced.items.length,
        },
      };
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : 'Error al sincronizar con la instancia.';
      const errorCode =
        message.startsWith('INSECURE_ORIGIN:')
          ? 'INSECURE_ORIGIN'
          : message.startsWith('AUTH_ERROR:')
          ? 'AUTH_ERROR'
          : 'NETWORK_ERROR';
      return {
        ok: false,
        status: 'LOCKED',
        errorCode,
        message: message.replace(/^(INSECURE_ORIGIN|AUTH_ERROR|NETWORK_ERROR):\s*/, ''),
      };
    }
  }
}

async function fetchServerTimeDriftMs(
  normalizedUrl: string,
  fetchImpl: ExtensionFetchFn
): Promise<number> {
  try {
    const t0 = Date.now();
    const res = await fetchImpl(`${normalizedUrl}/api/time`, { method: 'GET' });
    if (!res.ok) return 0;
    const t1 = Date.now();
    const json = (await res.json()) as { data?: { server_time_utc?: number } };
    const serverTime = json.data?.server_time_utc;
    if (typeof serverTime !== 'number') return 0;
    return Math.round(serverTime - (t0 + t1) / 2);
  } catch {
    return 0;
  }
}

/**
 * Fetches KDF parameters, authenticates via ADR-020 `auth_key`, downloads the
 * remote encrypted vault blob, and verifies decryption locally.
 */
export async function syncRemoteVaultSnapshot(
  config: RemoteVaultSyncConfig,
  fetchImpl: ExtensionFetchFn = globalThis.fetch.bind(globalThis)
): Promise<RemoteVaultSyncResult> {
  const normalizedUrl = config.instanceUrl.trim().replace(/\/+$/, '');
  if (!isSafeAutofillOrigin(normalizedUrl)) {
    throw new Error(
      'INSECURE_ORIGIN: La URL de la instancia debe usar HTTPS (o localhost en desarrollo).'
    );
  }

  const timeDriftOffsetMs = await fetchServerTimeDriftMs(normalizedUrl, fetchImpl);
  const cleanUsername = config.username.trim();
  const saltRes = await fetchImpl(
    `${normalizedUrl}/api/auth/salt?username=${encodeURIComponent(cleanUsername)}`
  );
  if (!saltRes.ok) {
    throw new Error(
      `AUTH_ERROR: No se encontró la cuenta "${cleanUsername}" (HTTP ${saltRes.status}).`
    );
  }

  const saltJson = (await saltRes.json()) as {
    success?: boolean;
    data?: {
      user_id?: string;
      kdf_salt?: string;
      kdf_algorithm?: KdfAlgorithm;
    };
  };

  const userId = saltJson.data?.user_id;
  const kdfSalt = saltJson.data?.kdf_salt;
  const kdfAlgorithm: KdfAlgorithm = saltJson.data?.kdf_algorithm ?? 'pbkdf2';
  const kdfIterations = kdfAlgorithm === 'argon2id' ? 3 : 600_000;

  if (!userId || !kdfSalt) {
    throw new Error('AUTH_ERROR: Parámetros KDF incompletos desde el servidor.');
  }

  const masterKey = await deriveMasterKeyDirect(
    config.masterPassword,
    base64ToBytes(kdfSalt),
    {
      algorithm: kdfAlgorithm,
      iterations: kdfIterations,
    }
  );
  const authKey = await deriveAuthKey(masterKey);

  const sessionRes = await fetchImpl(`${normalizedUrl}/api/auth/session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      user_id: userId,
      auth_key: authKey,
      device_name: 'Revolt Pass MV3 Extension',
    }),
  });
  if (!sessionRes.ok) {
    throw new Error(
      `AUTH_ERROR: Credenciales rechazadas por la instancia (HTTP ${sessionRes.status}).`
    );
  }

  const sessionJson = (await sessionRes.json()) as {
    success?: boolean;
    data?: {
      session_token?: string;
      verifier_enrolled?: boolean;
    };
  };
  let sessionToken = sessionJson.data?.session_token;
  if (!sessionToken) {
    throw new Error('AUTH_ERROR: El servidor no devolvió token de sesión.');
  }

  const vaultRes = await fetchImpl(`${normalizedUrl}/api/vault`, {
    method: 'GET',
    headers: {
      'X-User-Id': userId,
      'X-Session-Token': sessionToken,
    },
  });
  if (!vaultRes.ok) {
    throw new Error(
      `AUTH_ERROR: No se pudo descargar la bóveda cifrada (HTTP ${vaultRes.status}).`
    );
  }

  const rotatedToken = vaultRes.headers?.get?.('X-New-Session-Token');
  if (rotatedToken) {
    sessionToken = rotatedToken;
  }

  const vaultJson = (await vaultRes.json()) as {
    success?: boolean;
    data?: {
      encrypted_blob?: string;
      iv?: string;
      version?: number;
    };
  };
  const encryptedBlob = vaultJson.data?.encrypted_blob;
  const iv = vaultJson.data?.iv;
  if (!encryptedBlob || !iv) {
    throw new Error('AUTH_ERROR: La respuesta del servidor no incluye datos de bóveda.');
  }

  const items = await decryptVault(encryptedBlob, iv, masterKey);

  // If this was a legacy account without auth_verifier_hash, enroll verifier after local decryption
  if (sessionJson.data?.verifier_enrolled === false) {
    await fetchImpl(`${normalizedUrl}/api/auth/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        user_id: userId,
        session_token: sessionToken,
        auth_key: authKey,
        enroll_verifier: true,
      }),
    }).catch(() => undefined);
  }

  return {
    instanceUrl: normalizedUrl,
    userId,
    username: cleanUsername,
    sessionToken,
    timeDriftOffsetMs,
    snapshot: {
      encrypted_blob: encryptedBlob,
      iv,
      kdf_salt: kdfSalt,
      kdf_algorithm: kdfAlgorithm,
      kdf_iterations: kdfIterations,
      version: vaultJson.data?.version ?? 1,
      time_drift_offset_ms: timeDriftOffsetMs,
    },
    items,
    masterKey,
  };
}
