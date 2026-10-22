/**
 * Revolt Pass - Browser Extension Manifest V3 Background Service Worker (Milestone v2.1)
 *
 * Reuses `Mv3SessionManager` from `src/lib/extension/mv3SessionManager.ts` to guarantee:
 * - Zero-Knowledge decryption in volatile RAM.
 * - Strict 2-minute inactivity auto-lock via `chrome.alarms`.
 * - Non-silent reauthentication prompt (`LOCKED_REAUTH_REQUIRED`) if the SW is terminated by the browser.
 * - Cross-origin isolation via `isSafeAutofillOrigin` + `matchVaultItemsForTabUrl`.
 */

import {
  Mv3SessionManager,
  type EncryptedVaultSnapshot,
  type ExtensionAlarmsAdapter,
  type ExtensionSessionStorageAdapter,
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
    };
  };
  runtime: {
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

export type ExtensionMessage =
  | { type: 'REVOLT_GET_STATUS' }
  | {
      type: 'REVOLT_UNLOCK_MASTER_PASSWORD';
      masterPassword: string;
      snapshot?: EncryptedVaultSnapshot;
    }
  | { type: 'REVOLT_LOCK' }
  | { type: 'REVOLT_GET_TAB_CREDENTIALS'; tabUrl: string }
  | { type: 'REVOLT_GENERATE_TOTP'; itemId: string; tabUrl: string };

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

if (chromeApi?.alarms?.onAlarm) {
  chromeApi.alarms.onAlarm.addListener((alarm) => {
    void sessionManager.handleAlarm(alarm.name);
  });
}

if (chromeApi?.runtime?.onMessage) {
  chromeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    void (async () => {
      switch (message.type) {
        case 'REVOLT_GET_STATUS': {
          const status = await sessionManager.getStatus();
          sendResponse({ ok: true, status: status.status, data: status });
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
          const senderUrl = sender.url || sender.tab?.url;
          const res = await sessionManager.getCredentialsForTab(
            message.tabUrl,
            senderUrl
          );
          sendResponse(res);
          break;
        }
        case 'REVOLT_GENERATE_TOTP': {
          const senderUrl = sender.url || sender.tab?.url;
          const res = await sessionManager.generateTotpForTabItem(
            message.itemId,
            message.tabUrl,
            senderUrl
          );
          sendResponse(res);
          break;
        }
      }
    })();
    return true;
  });
}
