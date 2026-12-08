/**
 * Revolt Pass - Browser Extension Manifest V3 Background Service Worker (Milestone v2.1 / v2.6.1)
 *
 * Reuses `Mv3SessionManager` from `src/lib/extension/mv3SessionManager.ts` to guarantee:
 * - Zero-Knowledge decryption in volatile RAM.
 * - Strict 2-minute inactivity auto-lock via `chrome.alarms`.
 * - Non-silent reauthentication prompt (`LOCKED_REAUTH_REQUIRED`) if the SW is terminated by the browser.
 * - Strict sender verification: privileged messages accepted ONLY from extension UI pages (`popup.html`),
 *   while content scripts can only request TOTP generation for their own verified origin.
 */

import {
  Mv3SessionManager,
  type EncryptedVaultSnapshot,
  type ExtensionAlarmsAdapter,
  type ExtensionSessionStorageAdapter,
  type PinWrappedKeyRecord,
} from '../src/lib/extension/mv3SessionManager.ts';

interface ChromeRuntimeLike {
  alarms: {
    create(name: string, alarmInfo: { delayInMinutes: number }): void;
    clear(name: string): Promise<boolean>;
    onAlarm: {
      addListener(callback: (alarm: { name: string }) => void): void;
    };
  };
  storage: {
    session: {
      get(keys: string[]): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(keys: string[]): Promise<void>;
    };
    local: {
      get(keys: string[]): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(keys: string[]): Promise<void>;
    };
  };
  runtime: {
    getURL?: (path: string) => string;
    onMessage: {
      addListener(
        callback: (
          message: ExtensionMessage,
          sender: { url?: string; tab?: { url?: string } },
          sendResponse: (response: unknown) => void
        ) => boolean | undefined
      ): void;
    };
  };
}

interface ExtensionProfile {
  instanceUrl?: string;
  userId?: string;
  username?: string;
  sessionToken?: string;
  lastSyncedAt?: number;
}

export type ExtensionMessage =
  | { type: 'REVOLT_GET_STATUS' }
  | {
      type: 'REVOLT_SYNC_REMOTE_VAULT';
      instanceUrl: string;
      username: string;
      masterPassword: string;
    }
  | { type: 'REVOLT_REFRESH_VAULT' }
  | {
      type: 'REVOLT_UNLOCK_MASTER_PASSWORD';
      masterPassword: string;
      snapshot?: EncryptedVaultSnapshot;
    }
  | { type: 'REVOLT_SETUP_PIN'; pin: string }
  | { type: 'REVOLT_CLEAR_PIN' }
  | {
      type: 'REVOLT_UNLOCK_PIN';
      pin: string;
      snapshot?: EncryptedVaultSnapshot;
      pinRecord?: PinWrappedKeyRecord;
    }
  | { type: 'REVOLT_LOCK' }
  | { type: 'REVOLT_GET_TAB_CREDENTIALS'; tabUrl: string }
  | { type: 'REVOLT_SEARCH_VAULT'; query: string }
  | { type: 'REVOLT_GENERATE_TOTP'; itemId: string; tabUrl: string }
  | { type: 'REVOLT_GENERATE_TOTP_POPUP'; itemId: string };

const chromeApi = (globalThis as unknown as { chrome?: ChromeRuntimeLike }).chrome;

const alarmsAdapter: ExtensionAlarmsAdapter = {
  create(name, alarmInfo) {
    chromeApi?.alarms.create(name, alarmInfo);
  },
  async clear(name) {
    if (chromeApi?.alarms) {
      return chromeApi.alarms.clear(name);
    }
    return false;
  },
};

const sessionStorageAdapter: ExtensionSessionStorageAdapter = {
  async get(keys) {
    if (chromeApi?.storage?.session) {
      return chromeApi.storage.session.get(keys);
    }
    return {};
  },
  async set(items) {
    if (chromeApi?.storage?.session) {
      await chromeApi.storage.session.set(items);
    }
  },
  async remove(keys) {
    if (chromeApi?.storage?.session) {
      await chromeApi.storage.session.remove(keys);
    }
  },
};

export const sessionManager = new Mv3SessionManager(
  alarmsAdapter,
  sessionStorageAdapter
);

/**
 * Verifies whether a runtime message originated from our own extension UI page
 * (e.g. `chrome-extension://<id>/popup.html` or `moz-extension://<id>/popup.html`)
 * rather than a web page content script.
 */
export function isExtensionUiSender(sender: {
  url?: string;
  tab?: { url?: string };
}): boolean {
  if (sender.tab) return false;
  if (!sender.url) return false;
  const extensionOriginPrefix = chromeApi?.runtime?.getURL?.('') ?? '';
  if (extensionOriginPrefix) {
    return sender.url.startsWith(extensionOriginPrefix);
  }
  return (
    sender.url.startsWith('chrome-extension://') ||
    sender.url.startsWith('moz-extension://')
  );
}

if (chromeApi?.alarms?.onAlarm) {
  chromeApi.alarms.onAlarm.addListener((alarm) => {
    void sessionManager.handleAlarm(alarm.name);
  });
}

if (chromeApi?.runtime?.onMessage) {
  chromeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    void (async () => {
      const fromExtensionUi = isExtensionUiSender(sender);

      // Content scripts may ONLY request TOTP for their own verified origin
      if (!fromExtensionUi && message.type !== 'REVOLT_GENERATE_TOTP') {
        sendResponse({
          ok: false,
          status: 'LOCKED',
          errorCode: 'UNAUTHORIZED_SENDER',
          message: 'Operación permitida únicamente desde el popup oficial de Revolt Pass.',
        });
        return;
      }

      switch (message.type) {
        case 'REVOLT_GET_STATUS': {
          const status = await sessionManager.getStatus();
          let hasSyncedVault = false;
          let hasPinConfigured = false;
          let syncedUsername = '';
          let syncedInstanceUrl = '';
          let lastSyncedAt = 0;

          if (chromeApi.storage?.local) {
            const localData = await chromeApi.storage.local.get([
              'revolt_encrypted_vault_snapshot',
              'revolt_extension_pin_record',
              'revolt_extension_profile',
            ]);
            hasSyncedVault = Boolean(localData['revolt_encrypted_vault_snapshot']);
            hasPinConfigured = Boolean(localData['revolt_extension_pin_record']);
            const profile = localData['revolt_extension_profile'] as
              | ExtensionProfile
              | undefined;
            syncedUsername = profile?.username ?? '';
            syncedInstanceUrl = profile?.instanceUrl ?? '';
            lastSyncedAt = profile?.lastSyncedAt ?? 0;
          }

          sendResponse({
            ok: true,
            status: status.status,
            data: {
              ...status,
              hasSyncedVault,
              hasPinConfigured,
              syncedUsername,
              syncedInstanceUrl,
              lastSyncedAt,
            },
          });
          break;
        }
        case 'REVOLT_SYNC_REMOTE_VAULT': {
          const prevProfile = chromeApi.storage?.local
            ? ((
                await chromeApi.storage.local.get(['revolt_extension_profile'])
              )['revolt_extension_profile'] as ExtensionProfile | undefined)
            : undefined;

          const syncRes = await sessionManager.syncAndUnlockRemoteVault({
            instanceUrl: message.instanceUrl,
            username: message.username,
            masterPassword: message.masterPassword,
          });
          if (syncRes.ok && chromeApi.storage?.local) {
            // Clear stale local PIN if switching to a different account
            if (prevProfile?.userId && prevProfile.userId !== syncRes.data.userId) {
              await chromeApi.storage.local.remove(['revolt_extension_pin_record']);
            }
            await chromeApi.storage.local.set({
              revolt_encrypted_vault_snapshot: syncRes.data.snapshot,
              revolt_extension_profile: {
                instanceUrl: syncRes.data.instanceUrl,
                userId: syncRes.data.userId,
                username: syncRes.data.username,
                sessionToken: syncRes.data.sessionToken,
                lastSyncedAt: Date.now(),
              },
            });
          }
          sendResponse(
            syncRes.ok
              ? {
                  ok: true,
                  status: syncRes.status,
                  data: { itemCount: syncRes.data.itemCount },
                }
              : syncRes
          );
          break;
        }
        case 'REVOLT_REFRESH_VAULT': {
          if (!chromeApi.storage?.local) {
            sendResponse({
              ok: false,
              status: 'LOCKED',
              errorCode: 'NETWORK_ERROR',
              message: 'Almacenamiento local no disponible.',
            });
            return;
          }
          const localData = await chromeApi.storage.local.get([
            'revolt_encrypted_vault_snapshot',
            'revolt_extension_profile',
          ]);
          const snapshot = localData['revolt_encrypted_vault_snapshot'] as
            | EncryptedVaultSnapshot
            | undefined;
          const profile = localData['revolt_extension_profile'] as
            | ExtensionProfile
            | undefined;

          if (!snapshot || !profile?.instanceUrl || !profile?.userId) {
            sendResponse({
              ok: false,
              status: 'LOCKED',
              errorCode: 'INVALID_CREDENTIALS',
              message: 'No hay una instancia vinculada para sincronizar.',
            });
            return;
          }

          const refreshRes = await sessionManager.refreshRemoteVaultWithActiveKey({
            instanceUrl: profile.instanceUrl,
            userId: profile.userId,
            sessionToken: profile.sessionToken,
            currentSnapshot: snapshot,
          });
          if (refreshRes.ok) {
            await chromeApi.storage.local.set({
              revolt_encrypted_vault_snapshot: refreshRes.data.snapshot,
              revolt_extension_profile: {
                ...profile,
                sessionToken: refreshRes.data.sessionToken,
                lastSyncedAt: Date.now(),
              },
            });
            sendResponse({
              ok: true,
              status: refreshRes.status,
              data: {
                itemCount: refreshRes.data.itemCount,
                updated: refreshRes.data.updated,
              },
            });
          } else {
            sendResponse(refreshRes);
          }
          break;
        }
        case 'REVOLT_SETUP_PIN': {
          const pinRes = await sessionManager.wrapActiveMasterKeyWithPin(message.pin);
          if (pinRes.ok && chromeApi.storage?.local) {
            await chromeApi.storage.local.set({
              revolt_extension_pin_record: pinRes.data,
            });
          }
          sendResponse(
            pinRes.ok
              ? { ok: true, status: pinRes.status, data: { configured: true } }
              : pinRes
          );
          break;
        }
        case 'REVOLT_CLEAR_PIN': {
          if (chromeApi.storage?.local) {
            await chromeApi.storage.local.remove(['revolt_extension_pin_record']);
          }
          const st = await sessionManager.getStatus();
          sendResponse({ ok: true, status: st.status, data: { cleared: true } });
          break;
        }
        case 'REVOLT_UNLOCK_PIN': {
          let snapshot = message.snapshot;
          let pinRecord = message.pinRecord;
          if ((!snapshot || !pinRecord) && chromeApi.storage?.local) {
            const localData = await chromeApi.storage.local.get([
              'revolt_encrypted_vault_snapshot',
              'revolt_extension_pin_record',
            ]);
            snapshot =
              snapshot ??
              (localData['revolt_encrypted_vault_snapshot'] as
                | EncryptedVaultSnapshot
                | undefined);
            pinRecord =
              pinRecord ??
              (localData['revolt_extension_pin_record'] as
                | PinWrappedKeyRecord
                | undefined);
          }
          if (!snapshot || !pinRecord) {
            sendResponse({
              ok: false,
              status: 'LOCKED',
              errorCode: 'PIN_NOT_CONFIGURED',
              message: 'No hay PIN configurado o falta la bóveda sincronizada.',
            });
            return;
          }
          const res = await sessionManager.unlockWithPin(
            message.pin,
            pinRecord,
            snapshot
          );
          if (!res.ok && res.errorCode === 'PIN_LOCKED_OUT' && chromeApi.storage?.local) {
            await chromeApi.storage.local.remove(['revolt_extension_pin_record']);
          }
          sendResponse(res);
          break;
        }
        case 'REVOLT_UNLOCK_MASTER_PASSWORD': {
          let snapshot = message.snapshot;
          if (!snapshot && chromeApi.storage?.local) {
            const localData = await chromeApi.storage.local.get([
              'revolt_encrypted_vault_snapshot',
            ]);
            snapshot = localData[
              'revolt_encrypted_vault_snapshot'
            ] as EncryptedVaultSnapshot | undefined;
          }
          if (!snapshot) {
            sendResponse({
              ok: false,
              status: 'LOCKED',
              errorCode: 'INVALID_CREDENTIALS',
              message: 'No se encontró una bóveda sincronizada en este navegador.',
            });
            return;
          }
          const res = await sessionManager.unlockWithMasterPassword(
            message.masterPassword,
            snapshot
          );
          sendResponse(res);
          break;
        }
        case 'REVOLT_LOCK': {
          await sessionManager.lock();
          sendResponse({ ok: true, status: 'LOCKED', data: null });
          break;
        }
        case 'REVOLT_GET_TAB_CREDENTIALS': {
          // Popup UI is trusted; passing undefined skips cross-origin frame rejection
          const res = await sessionManager.getCredentialsForTab(
            message.tabUrl,
            undefined
          );
          sendResponse(res);
          break;
        }
        case 'REVOLT_SEARCH_VAULT': {
          const res = await sessionManager.searchUnlockedItems(message.query);
          sendResponse(res);
          break;
        }
        case 'REVOLT_GENERATE_TOTP': {
          // Trusted popup passes undefined; content scripts MUST pass their verified sender URL
          const senderFrameUrl = fromExtensionUi
            ? undefined
            : sender.url || sender.tab?.url;
          const res = await sessionManager.generateTotpForTabItem(
            message.itemId,
            message.tabUrl,
            senderFrameUrl
          );
          sendResponse(res);
          break;
        }
        case 'REVOLT_GENERATE_TOTP_POPUP': {
          const res = await sessionManager.generateTotpForItemById(message.itemId);
          sendResponse(res);
          break;
        }
      }
    })();
    return true;
  });
}
