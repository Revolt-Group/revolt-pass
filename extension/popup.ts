/**
 * Revolt Pass - Browser Extension Popup Controller (Milestone v2.1)
 *
 * Provides a standalone unlock flow inside the extension popup (independent of any open PWA tab),
 * displays explicit reauthentication warnings when the MV3 Service Worker was terminated while unlocked,
 * and lists credentials strictly matching the active tab's registrable domain (eTLD+1).
 */

import type {
  ExtensionResponse,
  ExtensionVaultStatus,
  MatchedCredentialDTO,
} from '../src/lib/extension/mv3SessionManager.ts';

interface ChromePopupLike {
  runtime: {
    sendMessage(message: unknown): Promise<unknown>;
  };
  tabs: {
    query(queryInfo: {
      active: boolean;
      currentWindow: boolean;
    }): Promise<Array<{ id?: number; url?: string }>>;
    sendMessage(tabId: number, message: unknown): Promise<unknown>;
  };
}

const chromeApi = (globalThis as unknown as { chrome?: ChromePopupLike }).chrome;

async function getActiveTab(): Promise<{ id?: number; url?: string }> {
  if (!chromeApi?.tabs) return {};
  const tabs = await chromeApi.tabs.query({ active: true, currentWindow: true });
  return tabs[0] ?? {};
}

export async function initializePopupUI(doc: Document = document): Promise<void> {
  const statusBadge = doc.getElementById('status-badge');
  const reauthBanner = doc.getElementById('reauth-banner');
  const unlockView = doc.getElementById('unlock-view');
  const credentialsView = doc.getElementById('credentials-view');
  const credentialsList = doc.getElementById('credentials-list');
  const unlockForm = doc.getElementById('unlock-form') as HTMLFormElement | null;
  const passwordInput = doc.getElementById(
    'master-password-input'
  ) as HTMLInputElement | null;
  const lockButton = doc.getElementById('lock-button');

  if (!chromeApi?.runtime) return;

  const statusResp = (await chromeApi.runtime.sendMessage({
    type: 'REVOLT_GET_STATUS',
  })) as ExtensionResponse<{ status: ExtensionVaultStatus }> | undefined;

  const currentStatus = statusResp?.status ?? 'LOCKED';

  if (currentStatus === 'LOCKED_REAUTH_REQUIRED' && reauthBanner) {
    reauthBanner.style.display = 'block';
  }

  if (currentStatus === 'UNLOCKED') {
    if (statusBadge) statusBadge.textContent = 'Desbloqueado (2m auto-lock)';
    if (unlockView) unlockView.style.display = 'none';
    if (credentialsView) credentialsView.style.display = 'block';

    const activeTab = await getActiveTab();
    if (activeTab.url && credentialsList) {
      const credsResp = (await chromeApi.runtime.sendMessage({
        type: 'REVOLT_GET_TAB_CREDENTIALS',
        tabUrl: activeTab.url,
      })) as ExtensionResponse<MatchedCredentialDTO[]> | undefined;

      credentialsList.textContent = '';
      if (credsResp?.ok && credsResp.data.length > 0) {
        for (const cred of credsResp.data) {
          const card = doc.createElement('div');
          card.className = 'card';
          const title = doc.createElement('div');
          title.style.fontWeight = '600';
          title.textContent = `${cred.issuer} (${cred.account})`;
          card.appendChild(title);

          const fillBtn = doc.createElement('button');
          fillBtn.textContent = cred.hasTotp
            ? 'Autocompletar + Copiar 2FA'
            : 'Autocompletar';
          fillBtn.style.marginTop = '8px';
          fillBtn.addEventListener('click', () => {
            void (async () => {
              if (activeTab.id !== undefined) {
                await chromeApi.tabs.sendMessage(activeTab.id, {
                  type: 'REVOLT_AUTOFILL_LOGIN',
                  itemId: cred.id,
                  username: cred.username,
                  password: cred.password,
                  hasTotp: cred.hasTotp,
                });
              }
              if (cred.hasTotp && activeTab.url) {
                const totpResp = (await chromeApi.runtime.sendMessage({
                  type: 'REVOLT_GENERATE_TOTP',
                  itemId: cred.id,
                  tabUrl: activeTab.url,
                })) as ExtensionResponse<{ code: string }> | undefined;
                if (totpResp?.ok && totpResp.data.code) {
                  await navigator.clipboard.writeText(totpResp.data.code);
                }
              }
            })();
          });
          card.appendChild(fillBtn);
          credentialsList.appendChild(card);
        }
      } else {
        const emptyMsg = doc.createElement('div');
        emptyMsg.className = 'card';
        emptyMsg.textContent =
          'No hay credenciales que coincidan con el dominio de esta pestaña.';
        credentialsList.appendChild(emptyMsg);
      }
    }
  }

  unlockForm?.addEventListener('submit', (e) => {
    e.preventDefault();
    const pwd = passwordInput?.value ?? '';
    if (!pwd) return;
    void (async () => {
      const res = (await chromeApi.runtime.sendMessage({
        type: 'REVOLT_UNLOCK_MASTER_PASSWORD',
        masterPassword: pwd,
      })) as ExtensionResponse<{ itemCount: number }> | undefined;
      if (res?.ok) {
        if (passwordInput) passwordInput.value = '';
        if (reauthBanner) reauthBanner.style.display = 'none';
        await initializePopupUI(doc);
      }
    })();
  });

  lockButton?.addEventListener('click', () => {
    void (async () => {
      await chromeApi.runtime.sendMessage({ type: 'REVOLT_LOCK' });
      await initializePopupUI(doc);
    })();
  });
}

if (typeof document !== 'undefined' && document.getElementById('unlock-form')) {
  void initializePopupUI(document);
}
