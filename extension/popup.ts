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
  const errorBanner = doc.getElementById('error-banner');
  const syncView = doc.getElementById('sync-view');
  const syncForm = doc.getElementById('sync-form') as HTMLFormElement | null;
  const syncInstanceInput = doc.getElementById('sync-instance-input') as HTMLInputElement | null;
  const syncUsernameInput = doc.getElementById('sync-username-input') as HTMLInputElement | null;
  const syncPasswordInput = doc.getElementById('sync-password-input') as HTMLInputElement | null;
  const cancelSyncBtn = doc.getElementById('cancel-sync-button');
  const openSyncBtn = doc.getElementById('open-sync-button');

  const unlockView = doc.getElementById('unlock-view');
  const pinUnlockForm = doc.getElementById('pin-unlock-form') as HTMLFormElement | null;
  const pinInput = doc.getElementById('pin-input') as HTMLInputElement | null;
  const credentialsView = doc.getElementById('credentials-view');
  const credentialsList = doc.getElementById('credentials-list');
  const unlockForm = doc.getElementById('unlock-form') as HTMLFormElement | null;
  const passwordInput = doc.getElementById(
    'master-password-input'
  ) as HTMLInputElement | null;
  const setupPinForm = doc.getElementById('setup-pin-form') as HTMLFormElement | null;
  const setupPinInput = doc.getElementById('setup-pin-input') as HTMLInputElement | null;
  const lockButton = doc.getElementById('lock-button');

  const showError = (msg: string | null) => {
    if (!errorBanner) return;
    if (msg) {
      errorBanner.textContent = msg;
      errorBanner.style.display = 'block';
    } else {
      errorBanner.textContent = '';
      errorBanner.style.display = 'none';
    }
  };

  if (!chromeApi?.runtime) return;

  const statusResp = (await chromeApi.runtime.sendMessage({
    type: 'REVOLT_GET_STATUS',
  })) as
    | ExtensionResponse<{
        status: ExtensionVaultStatus;
        hasSyncedVault?: boolean;
        hasPinConfigured?: boolean;
        syncedUsername?: string;
        syncedInstanceUrl?: string;
      }>
    | undefined;

  const currentStatus = statusResp?.status ?? 'LOCKED';
  const hasSyncedVault = statusResp?.ok ? Boolean(statusResp.data.hasSyncedVault) : true;
  const hasPinConfigured = statusResp?.ok ? Boolean(statusResp.data.hasPinConfigured) : false;

  if (statusResp?.ok && syncInstanceInput && !syncInstanceInput.value && statusResp.data.syncedInstanceUrl) {
    syncInstanceInput.value = statusResp.data.syncedInstanceUrl;
  }
  if (statusResp?.ok && syncUsernameInput && !syncUsernameInput.value && statusResp.data.syncedUsername) {
    syncUsernameInput.value = statusResp.data.syncedUsername;
  }

  if (reauthBanner) {
    reauthBanner.style.display = currentStatus === 'LOCKED_REAUTH_REQUIRED' ? 'block' : 'none';
  }

  if (currentStatus === 'UNLOCKED') {
    if (statusBadge) statusBadge.textContent = 'Desbloqueado (2m auto-lock)';
    if (syncView) syncView.style.display = 'none';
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
  } else {
    if (statusBadge) {
      statusBadge.textContent =
        currentStatus === 'LOCKED_REAUTH_REQUIRED' ? 'Reautenticar' : 'Bloqueado';
    }
    if (credentialsView) credentialsView.style.display = 'none';
    if (!hasSyncedVault) {
      if (syncView) syncView.style.display = 'block';
      if (unlockView) unlockView.style.display = 'none';
      if (cancelSyncBtn) cancelSyncBtn.style.display = 'none';
    } else {
      if (syncView) syncView.style.display = 'none';
      if (unlockView) unlockView.style.display = 'block';
      if (cancelSyncBtn) cancelSyncBtn.style.display = 'block';
      if (pinUnlockForm) {
        pinUnlockForm.style.display = hasPinConfigured ? 'block' : 'none';
      }
    }
  }

  if (openSyncBtn && !openSyncBtn.dataset.revoltBound) {
    openSyncBtn.dataset.revoltBound = 'true';
    openSyncBtn.addEventListener('click', () => {
      showError(null);
      if (unlockView) unlockView.style.display = 'none';
      if (syncView) syncView.style.display = 'block';
      if (cancelSyncBtn) cancelSyncBtn.style.display = 'block';
    });
  }

  if (cancelSyncBtn && !cancelSyncBtn.dataset.revoltBound) {
    cancelSyncBtn.dataset.revoltBound = 'true';
    cancelSyncBtn.addEventListener('click', () => {
      showError(null);
      if (syncView) syncView.style.display = 'none';
      if (unlockView) unlockView.style.display = 'block';
    });
  }

  if (syncForm && !syncForm.dataset.revoltBound) {
    syncForm.dataset.revoltBound = 'true';
    syncForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const instanceUrl = syncInstanceInput?.value.trim() ?? '';
      const username = syncUsernameInput?.value.trim() ?? '';
      const masterPassword = syncPasswordInput?.value ?? '';
      if (!instanceUrl || !username || !masterPassword) return;
      showError(null);
      void (async () => {
        const res = (await chromeApi.runtime.sendMessage({
          type: 'REVOLT_SYNC_REMOTE_VAULT',
          instanceUrl,
          username,
          masterPassword,
        })) as ExtensionResponse<{ itemCount: number }> | undefined;
        if (res?.ok) {
          if (syncPasswordInput) syncPasswordInput.value = '';
          await initializePopupUI(doc);
        } else {
          showError(res?.message ?? 'Error al sincronizar la bóveda.');
        }
      })();
    });
  }

  if (pinUnlockForm && !pinUnlockForm.dataset.revoltBound) {
    pinUnlockForm.dataset.revoltBound = 'true';
    pinUnlockForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const pin = pinInput?.value ?? '';
      if (!pin) return;
      showError(null);
      void (async () => {
        const res = (await chromeApi.runtime.sendMessage({
          type: 'REVOLT_UNLOCK_PIN',
          pin,
        })) as ExtensionResponse<{ itemCount: number }> | undefined;
        if (res?.ok) {
          if (pinInput) pinInput.value = '';
          if (reauthBanner) reauthBanner.style.display = 'none';
          await initializePopupUI(doc);
        } else {
          showError(res?.message ?? 'PIN inválido.');
        }
      })();
    });
  }

  if (unlockForm && !unlockForm.dataset.revoltBound) {
    unlockForm.dataset.revoltBound = 'true';
    unlockForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const pwd = passwordInput?.value ?? '';
      if (!pwd) return;
      showError(null);
      void (async () => {
        const res = (await chromeApi.runtime.sendMessage({
          type: 'REVOLT_UNLOCK_MASTER_PASSWORD',
          masterPassword: pwd,
        })) as ExtensionResponse<{ itemCount: number }> | undefined;
        if (res?.ok) {
          if (passwordInput) passwordInput.value = '';
          if (reauthBanner) reauthBanner.style.display = 'none';
          await initializePopupUI(doc);
        } else {
          showError(res?.message ?? 'Contraseña maestra inválida.');
        }
      })();
    });
  }

  if (setupPinForm && !setupPinForm.dataset.revoltBound) {
    setupPinForm.dataset.revoltBound = 'true';
    setupPinForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const pin = setupPinInput?.value ?? '';
      if (pin.trim().length < 4) {
        showError('El PIN debe tener al menos 4 dígitos.');
        return;
      }
      showError(null);
      void (async () => {
        const res = (await chromeApi.runtime.sendMessage({
          type: 'REVOLT_SETUP_PIN',
          pin,
        })) as ExtensionResponse<{ configured: boolean }> | undefined;
        if (res?.ok) {
          if (setupPinInput) setupPinInput.value = '';
        } else {
          showError(res?.message ?? 'No se pudo guardar el PIN.');
        }
      })();
    });
  }

  if (lockButton && !lockButton.dataset.revoltBound) {
    lockButton.dataset.revoltBound = 'true';
    lockButton.addEventListener('click', () => {
      showError(null);
      void (async () => {
        await chromeApi.runtime.sendMessage({ type: 'REVOLT_LOCK' });
        await initializePopupUI(doc);
      })();
    });
  }
}

if (typeof document !== 'undefined' && document.getElementById('unlock-form')) {
  void initializePopupUI(document);
}
