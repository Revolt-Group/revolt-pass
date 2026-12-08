/**
 * Revolt Pass - Browser Extension Popup Controller (Milestone v2.1 / v2.6.1)
 *
 * Linear/Raycast monochrome high-contrast popup with:
 * - Bilingual ES/EN toggle persisted in localStorage
 * - Segmented PIN vs Master Password unlock + password reveal toggle
 * - Live auto-lock countdown badge & 1-click remote vault refresh
 * - Matched active-tab credentials + full vault search
 * - Autofill (login + TOTP continuation), Copy User, Copy Pass, Live 6-digit TOTP + countdown
 * - Safe try/catch on restricted browser pages (`chrome://`, `about:`, Web Store)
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

type PopupLang = 'es' | 'en';

const POPUP_LANG_KEY = 'revolt_ext_lang';

const STRINGS: Record<PopupLang, Record<string, string>> = {
  es: {
    locked: 'Bloqueado',
    reauth: 'Reautenticar',
    unlockedPrefix: 'Activo',
    reauthBanner:
      'El Service Worker se suspendió por inactividad. Volvé a desbloquear tu bóveda para continuar.',
    syncHint:
      'Vinculá la extensión con tu instancia Zero-Knowledge de Revolt Pass para sincronizar una copia cifrada local.',
    instanceLabel: 'URL de la Instancia',
    usernameLabel: 'Usuario',
    passwordLabel: 'Contraseña Maestra',
    syncSubmit: 'Sincronizar y Desbloquear',
    syncing: 'Sincronizando...',
    cancelSync: 'Volver al Desbloqueo Local',
    tabPin: 'PIN Rápido',
    tabMaster: 'Contraseña Maestra',
    pinLabel: 'PIN de Extensión',
    pinPlaceholder: 'Ingresá tu PIN local',
    pinSubmit: 'Desbloquear con PIN',
    unlockSubmit: 'Desbloquear Bóveda',
    unlocking: 'Descifrando...',
    openSync: 'Cambiar / Vincular Instancia',
    searchPlaceholder: 'Buscar en toda la bóveda...',
    setupPinLabel: 'PIN rápido local (mín. 4 dígitos)',
    setupPinPlaceholder: 'Ej. 482910',
    setupPinBtn: 'Guardar PIN Local',
    clearPinBtn: 'Eliminar PIN Guardado',
    pinSaved: 'PIN rápido guardado localmente.',
    pinCleared: 'PIN eliminado.',
    matchedHeader: 'Coincidencias de pestaña',
    searchHeader: 'Resultados de búsqueda',
    noMatches: 'No hay credenciales para este dominio. Usá el buscador superior para ver toda tu bóveda.',
    noSearchMatches: 'Sin resultados para tu búsqueda.',
    restrictedTab: 'Esta página restringida no permite autocompletado directo. Copiá los datos manualmente.',
    autofill: 'Autocompletar',
    autofillTotp: 'Autocompletar + 2FA',
    copyUser: 'Usuario',
    copyPass: 'Clave',
    copyTotp: 'Copiar 2FA',
    copied: 'Copiado (auto-borrado 30s)',
    filled: 'Credenciales inyectadas en la página.',
    syncedOk: 'Bóveda sincronizada al día.',
    syncError: 'Error al sincronizar la bóveda.',
    pinError: 'PIN inválido.',
    pwdError: 'Contraseña maestra inválida.',
    pinMinError: 'El PIN debe tener al menos 4 caracteres.',
    refreshTitle: 'Sincronizar bóveda',
    pinTitle: 'Configurar PIN rápido',
    lockTitle: 'Bloquear ahora',
  },
  en: {
    locked: 'Locked',
    reauth: 'Re-auth',
    unlockedPrefix: 'Unlocked',
    reauthBanner:
      'Background Service Worker was suspended due to inactivity. Unlock your vault again to continue.',
    syncHint:
      'Link this extension to your Zero-Knowledge Revolt Pass instance to sync an encrypted local snapshot.',
    instanceLabel: 'Instance URL',
    usernameLabel: 'Username',
    passwordLabel: 'Master Password',
    syncSubmit: 'Sync & Unlock',
    syncing: 'Syncing...',
    cancelSync: 'Back to Local Unlock',
    tabPin: 'Quick PIN',
    tabMaster: 'Master Password',
    pinLabel: 'Extension PIN',
    pinPlaceholder: 'Enter local PIN',
    pinSubmit: 'Unlock with PIN',
    unlockSubmit: 'Unlock Vault',
    unlocking: 'Decrypting...',
    openSync: 'Link / Switch Instance',
    searchPlaceholder: 'Search entire vault...',
    setupPinLabel: 'Local quick PIN (min. 4 chars)',
    setupPinPlaceholder: 'e.g. 482910',
    setupPinBtn: 'Save Local PIN',
    clearPinBtn: 'Remove Saved PIN',
    pinSaved: 'Quick PIN saved locally.',
    pinCleared: 'Quick PIN removed.',
    matchedHeader: 'Matches for this tab',
    searchHeader: 'Search results',
    noMatches: 'No credentials match this tab domain. Use the search bar above to browse your vault.',
    noSearchMatches: 'No items match your search.',
    restrictedTab: 'Direct autofill is restricted on this page. Copy credentials manually instead.',
    autofill: 'Autofill',
    autofillTotp: 'Autofill + 2FA',
    copyUser: 'User',
    copyPass: 'Pass',
    copyTotp: 'Copy 2FA',
    copied: 'Copied (30s auto-clear)',
    filled: 'Credentials filled on page.',
    syncedOk: 'Vault synced and up to date.',
    syncError: 'Failed to sync vault.',
    pinError: 'Invalid PIN.',
    pwdError: 'Invalid master password.',
    pinMinError: 'PIN must be at least 4 characters.',
    refreshTitle: 'Sync vault',
    pinTitle: 'Configure quick PIN',
    lockTitle: 'Lock now',
  },
};

const chromeApi = (globalThis as unknown as { chrome?: ChromePopupLike }).chrome;

let countdownInterval: ReturnType<typeof setInterval> | null = null;
let totpRefreshInterval: ReturnType<typeof setInterval> | null = null;
let clipboardClearTimer: ReturnType<typeof setTimeout> | null = null;

function getPopupLang(): PopupLang {
  try {
    const saved = localStorage.getItem(POPUP_LANG_KEY);
    if (saved === 'en' || saved === 'es') return saved;
  } catch {
    // Ignore
  }
  return typeof navigator !== 'undefined' && navigator.language?.toLowerCase().startsWith('en')
    ? 'en'
    : 'es';
}

function setPopupLang(lang: PopupLang): void {
  try {
    localStorage.setItem(POPUP_LANG_KEY, lang);
  } catch {
    // Ignore
  }
}

async function getActiveTab(): Promise<{ id?: number; url?: string }> {
  if (!chromeApi?.tabs) return {};
  const tabs = await chromeApi.tabs.query({ active: true, currentWindow: true });
  return tabs[0] ?? {};
}

function formatCountdown(ms: number): string {
  const totalSec = Math.max(0, Math.ceil(ms / 1000));
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return `${m}:${String(s).padStart(2, '0')}`;
}

function formatTotpDisplay(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

async function copyTextWithAutoClear(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
  if (clipboardClearTimer) clearTimeout(clipboardClearTimer);
  clipboardClearTimer = setTimeout(() => {
    void navigator.clipboard
      .readText()
      .then((cur) => {
        if (cur === text) {
          return navigator.clipboard.writeText('');
        }
        return undefined;
      })
      .catch(() => undefined);
  }, 30_000);
}

export async function initializePopupUI(doc: Document = document): Promise<void> {
  if (countdownInterval) {
    clearInterval(countdownInterval);
    countdownInterval = null;
  }
  if (totpRefreshInterval) {
    clearInterval(totpRefreshInterval);
    totpRefreshInterval = null;
  }

  let lang = getPopupLang();
  const t = (key: string): string => STRINGS[lang][key] ?? key;

  const langToggle = doc.getElementById('lang-toggle');
  const profileSubtitle = doc.getElementById('profile-subtitle');
  const statusBadge = doc.getElementById('status-badge');
  const reauthBanner = doc.getElementById('reauth-banner');
  const errorBanner = doc.getElementById('error-banner');
  const infoBanner = doc.getElementById('info-banner');

  const syncView = doc.getElementById('sync-view');
  const syncForm = doc.getElementById('sync-form') as HTMLFormElement | null;
  const syncInstanceInput = doc.getElementById('sync-instance-input') as HTMLInputElement | null;
  const syncUsernameInput = doc.getElementById('sync-username-input') as HTMLInputElement | null;
  const syncPasswordInput = doc.getElementById('sync-password-input') as HTMLInputElement | null;
  const syncSubmitBtn = doc.getElementById('sync-submit-btn') as HTMLButtonElement | null;
  const cancelSyncBtn = doc.getElementById('cancel-sync-button');
  const openSyncBtn = doc.getElementById('open-sync-button');

  const unlockView = doc.getElementById('unlock-view');
  const unlockTabs = doc.getElementById('unlock-tabs');
  const tabPinBtn = doc.getElementById('tab-pin-btn');
  const tabPwdBtn = doc.getElementById('tab-pwd-btn');
  const pinUnlockForm = doc.getElementById('pin-unlock-form') as HTMLFormElement | null;
  const pinInput = doc.getElementById('pin-input') as HTMLInputElement | null;
  const pinSubmitBtn = doc.getElementById('pin-submit-btn') as HTMLButtonElement | null;
  const unlockForm = doc.getElementById('unlock-form') as HTMLFormElement | null;
  const passwordInput = doc.getElementById('master-password-input') as HTMLInputElement | null;
  const unlockSubmitBtn = doc.getElementById('unlock-submit-btn') as HTMLButtonElement | null;

  const credentialsView = doc.getElementById('credentials-view');
  const searchInput = doc.getElementById('search-input') as HTMLInputElement | null;
  const refreshButton = doc.getElementById('refresh-button') as HTMLButtonElement | null;
  const pinDrawerToggle = doc.getElementById('pin-drawer-toggle');
  const pinDrawer = doc.getElementById('pin-drawer');
  const setupPinForm = doc.getElementById('setup-pin-form') as HTMLFormElement | null;
  const setupPinInput = doc.getElementById('setup-pin-input') as HTMLInputElement | null;
  const clearPinButton = doc.getElementById('clear-pin-button');
  const lockButton = doc.getElementById('lock-button');
  const sectionLabel = doc.getElementById('section-label');
  const domainPill = doc.getElementById('domain-pill');
  const credentialsList = doc.getElementById('credentials-list');

  const applyStaticCopy = () => {
    doc.documentElement.lang = lang;
    if (langToggle) langToggle.textContent = lang.toUpperCase();
    const setText = (id: string, key: string) => {
      const el = doc.getElementById(id);
      if (el) el.textContent = t(key);
    };
    setText('reauth-banner', 'reauthBanner');
    setText('sync-hint', 'syncHint');
    setText('sync-instance-label', 'instanceLabel');
    setText('sync-username-label', 'usernameLabel');
    setText('sync-password-label', 'passwordLabel');
    setText('sync-submit-btn', 'syncSubmit');
    setText('cancel-sync-button', 'cancelSync');
    setText('tab-pin-btn', 'tabPin');
    setText('tab-pwd-btn', 'tabMaster');
    setText('pin-label', 'pinLabel');
    setText('pin-submit-btn', 'pinSubmit');
    setText('master-password-label', 'passwordLabel');
    setText('unlock-submit-btn', 'unlockSubmit');
    setText('open-sync-button', 'openSync');
    setText('setup-pin-label', 'setupPinLabel');
    setText('setup-pin-submit-btn', 'setupPinBtn');
    setText('clear-pin-button', 'clearPinBtn');
    if (pinInput) pinInput.placeholder = t('pinPlaceholder');
    if (passwordInput) passwordInput.placeholder = '••••••••••••';
    if (searchInput) searchInput.placeholder = t('searchPlaceholder');
    if (setupPinInput) setupPinInput.placeholder = t('setupPinPlaceholder');
    if (refreshButton) refreshButton.title = t('refreshTitle');
    if (pinDrawerToggle) pinDrawerToggle.title = t('pinTitle');
    if (lockButton) lockButton.title = t('lockTitle');
  };

  applyStaticCopy();

  const showError = (msg: string | null) => {
    if (!errorBanner) return;
    if (msg) {
      errorBanner.textContent = msg;
      errorBanner.style.display = 'block';
      if (infoBanner) infoBanner.style.display = 'none';
    } else {
      errorBanner.textContent = '';
      errorBanner.style.display = 'none';
    }
  };

  const showInfo = (msg: string | null) => {
    if (!infoBanner) return;
    if (msg) {
      infoBanner.textContent = msg;
      infoBanner.style.display = 'block';
      if (errorBanner) errorBanner.style.display = 'none';
      setTimeout(() => {
        if (infoBanner.textContent === msg) {
          infoBanner.style.display = 'none';
        }
      }, 2800);
    } else {
      infoBanner.textContent = '';
      infoBanner.style.display = 'none';
    }
  };

  // Bind eye toggles once
  doc.querySelectorAll<HTMLButtonElement>('[data-toggle-pwd]').forEach((btn) => {
    if (btn.dataset.revoltBound) return;
    btn.dataset.revoltBound = 'true';
    btn.addEventListener('click', () => {
      const targetId = btn.dataset.togglePwd;
      if (!targetId) return;
      const input = doc.getElementById(targetId) as HTMLInputElement | null;
      if (!input) return;
      input.type = input.type === 'password' ? 'text' : 'password';
    });
  });

  if (langToggle && !langToggle.dataset.revoltBound) {
    langToggle.dataset.revoltBound = 'true';
    langToggle.addEventListener('click', () => {
      lang = getPopupLang() === 'es' ? 'en' : 'es';
      setPopupLang(lang);
      void initializePopupUI(doc);
    });
  }

  if (!chromeApi?.runtime) return;

  const statusResp = (await chromeApi.runtime.sendMessage({
    type: 'REVOLT_GET_STATUS',
  })) as
    | ExtensionResponse<{
        status: ExtensionVaultStatus;
        remainingIdleMs?: number;
        itemCount?: number;
        hasSyncedVault?: boolean;
        hasPinConfigured?: boolean;
        syncedUsername?: string;
        syncedInstanceUrl?: string;
      }>
    | undefined;

  const currentStatus = statusResp?.status ?? 'LOCKED';
  const hasSyncedVault = statusResp?.ok ? Boolean(statusResp.data.hasSyncedVault) : true;
  const hasPinConfigured = statusResp?.ok ? Boolean(statusResp.data.hasPinConfigured) : false;

  if (statusResp?.ok && profileSubtitle) {
    if (statusResp.data.syncedUsername) {
      let host = '';
      try {
        host = statusResp.data.syncedInstanceUrl
          ? new URL(statusResp.data.syncedInstanceUrl).hostname
          : '';
      } catch {
        host = '';
      }
      profileSubtitle.textContent = host
        ? `@${statusResp.data.syncedUsername} · ${host}`
        : `@${statusResp.data.syncedUsername}`;
    } else {
      profileSubtitle.textContent = 'MV3 Zero-Knowledge';
    }
  }

  if (statusResp?.ok && syncInstanceInput && !syncInstanceInput.value && statusResp.data.syncedInstanceUrl) {
    syncInstanceInput.value = statusResp.data.syncedInstanceUrl;
  }
  if (statusResp?.ok && syncUsernameInput && !syncUsernameInput.value && statusResp.data.syncedUsername) {
    syncUsernameInput.value = statusResp.data.syncedUsername;
  }

  if (reauthBanner) {
    reauthBanner.style.display = currentStatus === 'LOCKED_REAUTH_REQUIRED' ? 'block' : 'none';
  }

  const setUnlockTab = (mode: 'pin' | 'master') => {
    if (mode === 'pin' && hasPinConfigured) {
      if (pinUnlockForm) pinUnlockForm.style.display = 'block';
      if (unlockForm) unlockForm.style.display = 'none';
      tabPinBtn?.classList.add('active');
      tabPwdBtn?.classList.remove('active');
      pinInput?.focus();
    } else {
      if (pinUnlockForm) pinUnlockForm.style.display = 'none';
      if (unlockForm) unlockForm.style.display = 'block';
      tabPwdBtn?.classList.add('active');
      tabPinBtn?.classList.remove('active');
      passwordInput?.focus();
    }
  };

  if (tabPinBtn && !tabPinBtn.dataset.revoltBound) {
    tabPinBtn.dataset.revoltBound = 'true';
    tabPinBtn.addEventListener('click', () => setUnlockTab('pin'));
  }
  if (tabPwdBtn && !tabPwdBtn.dataset.revoltBound) {
    tabPwdBtn.dataset.revoltBound = 'true';
    tabPwdBtn.addEventListener('click', () => setUnlockTab('master'));
  }

  if (currentStatus === 'UNLOCKED') {
    let remainingMs = statusResp?.ok ? statusResp.data.remainingIdleMs ?? 120_000 : 120_000;
    const renderBadge = () => {
      if (!statusBadge) return;
      statusBadge.className = 'badge unlocked';
      statusBadge.textContent = `${t('unlockedPrefix')} ${formatCountdown(remainingMs)}`;
    };
    renderBadge();
    countdownInterval = setInterval(() => {
      remainingMs = Math.max(0, remainingMs - 1000);
      renderBadge();
      if (remainingMs <= 0) {
        void initializePopupUI(doc);
      }
    }, 1000);

    if (syncView) syncView.style.display = 'none';
    if (unlockView) unlockView.style.display = 'none';
    if (credentialsView) credentialsView.style.display = 'block';
    if (clearPinButton) clearPinButton.style.display = hasPinConfigured ? 'block' : 'none';

    const activeTab = await getActiveTab();
    let activeHost = '';
    if (activeTab.url) {
      try {
        activeHost = new URL(activeTab.url).hostname;
      } catch {
        activeHost = '';
      }
    }
    if (domainPill) domainPill.textContent = activeHost || '—';

    const liveTotpSlots: Array<{
      itemId: string;
      codeEl: HTMLElement;
      ttlEl: HTMLElement;
    }> = [];

    const refreshLiveTotpSlots = async () => {
      for (const slot of liveTotpSlots) {
        const resp = (await chromeApi.runtime.sendMessage({
          type: 'REVOLT_GENERATE_TOTP_POPUP',
          itemId: slot.itemId,
        })) as
          | ExtensionResponse<{ code: string; period: number; remainingSeconds: number }>
          | undefined;
        if (resp?.ok) {
          slot.codeEl.textContent = formatTotpDisplay(resp.data.code);
          slot.ttlEl.textContent = `${resp.data.remainingSeconds}s`;
          slot.ttlEl.className =
            resp.data.remainingSeconds <= 5 ? 'totp-ttl warn' : 'totp-ttl';
        }
      }
    };

    const renderCredentialList = async (
      creds: MatchedCredentialDTO[],
      isSearchMode: boolean
    ) => {
      if (!credentialsList) return;
      credentialsList.textContent = '';
      liveTotpSlots.length = 0;

      if (sectionLabel) {
        sectionLabel.textContent = isSearchMode ? t('searchHeader') : t('matchedHeader');
      }

      if (creds.length === 0) {
        const empty = doc.createElement('div');
        empty.className = 'card empty-card';
        empty.textContent = isSearchMode ? t('noSearchMatches') : t('noMatches');
        credentialsList.appendChild(empty);
        return;
      }

      for (const cred of creds) {
        const card = doc.createElement('div');
        card.className = 'cred-card';

        const head = doc.createElement('div');
        head.className = 'cred-head';

        const meta = doc.createElement('div');
        meta.style.minWidth = '0';
        const title = doc.createElement('div');
        title.className = 'cred-title';
        title.textContent = cred.issuer || cred.account;
        meta.appendChild(title);

        if (cred.account) {
          const sub = doc.createElement('div');
          sub.className = 'cred-sub';
          sub.textContent = cred.account;
          meta.appendChild(sub);
        }
        head.appendChild(meta);

        const chip = doc.createElement('span');
        chip.className = 'type-chip';
        chip.textContent = cred.hasTotp && cred.type === 'login' ? 'LOGIN + 2FA' : cred.type.toUpperCase();
        head.appendChild(chip);
        card.appendChild(head);

        // Live TOTP box
        if (cred.hasTotp) {
          const totpRow = doc.createElement('div');
          totpRow.className = 'totp-row';
          const codeEl = doc.createElement('span');
          codeEl.className = 'totp-code';
          codeEl.textContent = '••• •••';
          const ttlEl = doc.createElement('span');
          ttlEl.className = 'totp-ttl';
          ttlEl.textContent = '--s';
          totpRow.appendChild(codeEl);
          totpRow.appendChild(ttlEl);
          card.appendChild(totpRow);
          liveTotpSlots.push({ itemId: cred.id, codeEl, ttlEl });
        }

        const actions = doc.createElement('div');
        actions.className = 'cred-actions';

        if (!isSearchMode && activeTab.id !== undefined) {
          const fillBtn = doc.createElement('button');
          fillBtn.type = 'button';
          fillBtn.textContent = cred.hasTotp ? t('autofillTotp') : t('autofill');
          fillBtn.addEventListener('click', () => {
            void (async () => {
              let filledOnPage = false;
              if (activeTab.id !== undefined) {
                try {
                  await chromeApi.tabs.sendMessage(activeTab.id, {
                    type: 'REVOLT_AUTOFILL_LOGIN',
                    itemId: cred.id,
                    username: cred.username,
                    password: cred.password,
                    hasTotp: cred.hasTotp,
                  });
                  filledOnPage = true;
                } catch {
                  showError(t('restrictedTab'));
                }
              }

              if (cred.hasTotp) {
                const totpResp = (await chromeApi.runtime.sendMessage({
                  type: 'REVOLT_GENERATE_TOTP_POPUP',
                  itemId: cred.id,
                })) as ExtensionResponse<{ code: string }> | undefined;
                if (totpResp?.ok && totpResp.data.code) {
                  if (activeTab.id !== undefined && filledOnPage) {
                    try {
                      await chromeApi.tabs.sendMessage(activeTab.id, {
                        type: 'REVOLT_AUTOFILL_TOTP',
                        code: totpResp.data.code,
                      });
                    } catch {
                      // Ignore if no TOTP input on page yet
                    }
                  }
                  await copyTextWithAutoClear(totpResp.data.code);
                  showInfo(t('copied'));
                  return;
                }
              }

              if (filledOnPage) {
                showInfo(t('filled'));
              }
            })();
          });
          actions.appendChild(fillBtn);
        }

        if (cred.username) {
          const copyUserBtn = doc.createElement('button');
          copyUserBtn.type = 'button';
          copyUserBtn.className = 'btn-secondary';
          copyUserBtn.style.marginTop = '0';
          copyUserBtn.textContent = t('copyUser');
          copyUserBtn.addEventListener('click', () => {
            void copyTextWithAutoClear(cred.username || '').then(() => showInfo(t('copied')));
          });
          actions.appendChild(copyUserBtn);
        }

        if (cred.password) {
          const copyPassBtn = doc.createElement('button');
          copyPassBtn.type = 'button';
          copyPassBtn.className = 'btn-secondary';
          copyPassBtn.style.marginTop = '0';
          copyPassBtn.textContent = t('copyPass');
          copyPassBtn.addEventListener('click', () => {
            void copyTextWithAutoClear(cred.password || '').then(() => showInfo(t('copied')));
          });
          actions.appendChild(copyPassBtn);
        }

        if (cred.hasTotp) {
          const copyTotpBtn = doc.createElement('button');
          copyTotpBtn.type = 'button';
          copyTotpBtn.className = 'btn-secondary';
          copyTotpBtn.style.marginTop = '0';
          copyTotpBtn.textContent = t('copyTotp');
          copyTotpBtn.addEventListener('click', () => {
            void (async () => {
              const resp = (await chromeApi.runtime.sendMessage({
                type: 'REVOLT_GENERATE_TOTP_POPUP',
                itemId: cred.id,
              })) as ExtensionResponse<{ code: string }> | undefined;
              if (resp?.ok && resp.data.code) {
                await copyTextWithAutoClear(resp.data.code);
                showInfo(t('copied'));
              }
            })();
          });
          actions.appendChild(copyTotpBtn);
        }

        card.appendChild(actions);
        credentialsList.appendChild(card);
      }

      if (liveTotpSlots.length > 0) {
        await refreshLiveTotpSlots();
      }
    };

    const loadTabCredentials = async () => {
      if (!activeTab.url) {
        await renderCredentialList([], false);
        return;
      }
      const credsResp = (await chromeApi.runtime.sendMessage({
        type: 'REVOLT_GET_TAB_CREDENTIALS',
        tabUrl: activeTab.url,
      })) as ExtensionResponse<MatchedCredentialDTO[]> | undefined;
      if (credsResp?.ok) {
        await renderCredentialList(credsResp.data, false);
      } else {
        await renderCredentialList([], false);
      }
    };

    await loadTabCredentials();
    totpRefreshInterval = setInterval(() => {
      if (liveTotpSlots.length > 0) {
        void refreshLiveTotpSlots();
      }
    }, 1000);

    if (searchInput && !searchInput.dataset.revoltBound) {
      searchInput.dataset.revoltBound = 'true';
      searchInput.addEventListener('input', () => {
        const q = searchInput.value.trim();
        void (async () => {
          if (!q) {
            await loadTabCredentials();
            return;
          }
          const searchResp = (await chromeApi.runtime.sendMessage({
            type: 'REVOLT_SEARCH_VAULT',
            query: q,
          })) as ExtensionResponse<MatchedCredentialDTO[]> | undefined;
          if (searchResp?.ok) {
            await renderCredentialList(searchResp.data, true);
          }
        })();
      });
    }
  } else {
    if (statusBadge) {
      if (currentStatus === 'LOCKED_REAUTH_REQUIRED') {
        statusBadge.className = 'badge reauth';
        statusBadge.textContent = t('reauth');
      } else {
        statusBadge.className = 'badge locked';
        statusBadge.textContent = t('locked');
      }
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
      if (unlockTabs) unlockTabs.style.display = hasPinConfigured ? 'grid' : 'none';
      setUnlockTab(hasPinConfigured ? 'pin' : 'master');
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

  if (pinDrawerToggle && !pinDrawerToggle.dataset.revoltBound) {
    pinDrawerToggle.dataset.revoltBound = 'true';
    pinDrawerToggle.addEventListener('click', () => {
      if (!pinDrawer) return;
      pinDrawer.style.display = pinDrawer.style.display === 'block' ? 'none' : 'block';
    });
  }

  if (refreshButton && !refreshButton.dataset.revoltBound) {
    refreshButton.dataset.revoltBound = 'true';
    refreshButton.addEventListener('click', () => {
      refreshButton.disabled = true;
      showError(null);
      void (async () => {
        try {
          const res = (await chromeApi.runtime.sendMessage({
            type: 'REVOLT_REFRESH_VAULT',
          })) as ExtensionResponse<{ itemCount: number; updated: boolean }> | undefined;
          if (res?.ok) {
            showInfo(t('syncedOk'));
            await initializePopupUI(doc);
          } else {
            showError(res?.message ?? t('syncError'));
          }
        } finally {
          refreshButton.disabled = false;
        }
      })();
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
      if (syncSubmitBtn) {
        syncSubmitBtn.disabled = true;
        syncSubmitBtn.textContent = t('syncing');
      }
      void (async () => {
        try {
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
            showError(res?.message ?? t('syncError'));
          }
        } finally {
          if (syncSubmitBtn) {
            syncSubmitBtn.disabled = false;
            syncSubmitBtn.textContent = t('syncSubmit');
          }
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
      if (pinSubmitBtn) {
        pinSubmitBtn.disabled = true;
        pinSubmitBtn.textContent = t('unlocking');
      }
      void (async () => {
        try {
          const res = (await chromeApi.runtime.sendMessage({
            type: 'REVOLT_UNLOCK_PIN',
            pin,
          })) as ExtensionResponse<{ itemCount: number }> | undefined;
          if (res?.ok) {
            if (pinInput) pinInput.value = '';
            if (reauthBanner) reauthBanner.style.display = 'none';
            await initializePopupUI(doc);
          } else {
            showError(res?.message ?? t('pinError'));
            if (res && !res.ok && res.errorCode === 'PIN_LOCKED_OUT') {
              await initializePopupUI(doc);
            }
          }
        } finally {
          if (pinSubmitBtn) {
            pinSubmitBtn.disabled = false;
            pinSubmitBtn.textContent = t('pinSubmit');
          }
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
      if (unlockSubmitBtn) {
        unlockSubmitBtn.disabled = true;
        unlockSubmitBtn.textContent = t('unlocking');
      }
      void (async () => {
        try {
          const res = (await chromeApi.runtime.sendMessage({
            type: 'REVOLT_UNLOCK_MASTER_PASSWORD',
            masterPassword: pwd,
          })) as ExtensionResponse<{ itemCount: number }> | undefined;
          if (res?.ok) {
            if (passwordInput) passwordInput.value = '';
            if (reauthBanner) reauthBanner.style.display = 'none';
            await initializePopupUI(doc);
          } else {
            showError(res?.message ?? t('pwdError'));
          }
        } finally {
          if (unlockSubmitBtn) {
            unlockSubmitBtn.disabled = false;
            unlockSubmitBtn.textContent = t('unlockSubmit');
          }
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
        showError(t('pinMinError'));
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
          if (clearPinButton) clearPinButton.style.display = 'block';
          if (pinDrawer) pinDrawer.style.display = 'none';
          showInfo(t('pinSaved'));
        } else {
          showError(res?.message ?? t('pinError'));
        }
      })();
    });
  }

  if (clearPinButton && !clearPinButton.dataset.revoltBound) {
    clearPinButton.dataset.revoltBound = 'true';
    clearPinButton.addEventListener('click', () => {
      void (async () => {
        await chromeApi.runtime.sendMessage({ type: 'REVOLT_CLEAR_PIN' });
        clearPinButton.style.display = 'none';
        if (pinDrawer) pinDrawer.style.display = 'none';
        showInfo(t('pinCleared'));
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
