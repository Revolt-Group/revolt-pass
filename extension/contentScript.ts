/**
 * Revolt Pass - Browser Extension Contextual Content Script (Milestone v2.1)
 *
 * Runs strictly in top-level HTTPS/localhost frames (`all_frames: false`):
 * 1. Detects login forms (`input[type="password"]`) and 2FA challenge inputs (`input[autocomplete="one-time-code"]`).
 * 2. Listens for autofill commands from the extension popup or triggers post-submit 2FA continuation.
 * 3. Immediately after a login form is submitted with a credential that has 2FA configured,
 *    schedules/injects or copies the 6-digit TOTP code.
 */

import {
  createPostSubmitTotpContinuation,
  detectAuthFieldsInRoot,
  fillLoginCredentials,
  fillTotpCode,
  isContinuationValidForUrl,
  type PendingTotpContinuation,
} from '../src/lib/extension/autofillEngine.ts';
import { isSafeAutofillOrigin } from '../src/lib/extension/domainMatcher.ts';

interface ChromeContentRuntimeLike {
  runtime: {
    sendMessage(message: unknown): Promise<unknown>;
    onMessage: {
      addListener(
        callback: (
          message: ContentScriptCommand,
          sender: unknown,
          sendResponse: (response: unknown) => void
        ) => boolean | undefined
      ): void;
    };
  };
}

export type ContentScriptCommand =
  | {
      type: 'REVOLT_AUTOFILL_LOGIN';
      itemId: string;
      username?: string;
      password?: string;
      hasTotp?: boolean;
    }
  | {
      type: 'REVOLT_AUTOFILL_TOTP';
      code: string;
    };

const SESSION_CONTINUATION_KEY = 'revolt_pending_totp_continuation';

const chromeApi = (
  globalThis as unknown as { chrome?: ChromeContentRuntimeLike }
).chrome;

function savePendingContinuation(continuation: PendingTotpContinuation | null): void {
  try {
    if (!continuation) {
      sessionStorage.removeItem(SESSION_CONTINUATION_KEY);
    } else {
      sessionStorage.setItem(
        SESSION_CONTINUATION_KEY,
        JSON.stringify(continuation)
      );
    }
  } catch {
    // Ignore restricted sessionStorage contexts
  }
}

function loadPendingContinuation(): PendingTotpContinuation | null {
  try {
    const raw = sessionStorage.getItem(SESSION_CONTINUATION_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as PendingTotpContinuation;
  } catch {
    return null;
  }
}

async function handlePostSubmitTotpIfPresent(): Promise<void> {
  if (!isSafeAutofillOrigin(window.location.href)) return;
  const continuation = loadPendingContinuation();
  if (!continuation || !isContinuationValidForUrl(continuation, window.location.href)) {
    if (continuation) savePendingContinuation(null);
    return;
  }

  const detected = detectAuthFieldsInRoot(document);
  if (!detected.totpInput || !chromeApi?.runtime) return;

  const response = (await chromeApi.runtime.sendMessage({
    type: 'REVOLT_GENERATE_TOTP',
    itemId: continuation.itemId,
    tabUrl: window.location.href,
  })) as { ok: boolean; data?: { code: string } } | undefined;

  if (response?.ok && response.data?.code) {
    fillTotpCode(detected, response.data.code);
    savePendingContinuation(null);
  }
}

let totpObserver: MutationObserver | null = null;

function watchSpaForPostSubmitTotp(): void {
  if (totpObserver || typeof MutationObserver === 'undefined' || !document.body) return;
  const continuation = loadPendingContinuation();
  if (!continuation || !isContinuationValidForUrl(continuation, window.location.href)) return;

  totpObserver = new MutationObserver(() => {
    const active = loadPendingContinuation();
    if (!active || !isContinuationValidForUrl(active, window.location.href)) {
      totpObserver?.disconnect();
      totpObserver = null;
      return;
    }
    const detected = detectAuthFieldsInRoot(document);
    if (detected.totpInput) {
      totpObserver?.disconnect();
      totpObserver = null;
      void handlePostSubmitTotpIfPresent();
    }
  });
  totpObserver.observe(document.body, { childList: true, subtree: true });
  setTimeout(() => {
    totpObserver?.disconnect();
    totpObserver = null;
  }, 60_000);
}

if (typeof document !== 'undefined' && isSafeAutofillOrigin(window.location.href)) {
  void handlePostSubmitTotpIfPresent();
  watchSpaForPostSubmitTotp();

  chromeApi?.runtime?.onMessage.addListener((message, _sender, sendResponse) => {
    if (message.type === 'REVOLT_AUTOFILL_LOGIN') {
      const detected = detectAuthFieldsInRoot(document);
      const result = fillLoginCredentials(detected, {
        username: message.username,
        password: message.password,
      });

      if (message.hasTotp && message.itemId) {
        const cont = createPostSubmitTotpContinuation(
          window.location.href,
          message.itemId
        );
        savePendingContinuation(cont);
        watchSpaForPostSubmitTotp();

        if (detected.formElement) {
          detected.formElement.addEventListener(
            'submit',
            () => {
              void (async () => {
                const resp = (await chromeApi?.runtime?.sendMessage({
                  type: 'REVOLT_GENERATE_TOTP',
                  itemId: message.itemId,
                  tabUrl: window.location.href,
                })) as { ok: boolean; data?: { code: string } } | undefined;
                if (resp?.ok && resp.data?.code) {
                  try {
                    await navigator.clipboard.writeText(resp.data.code);
                  } catch {
                    // Fallback to continuation on next page load
                  }
                }
              })();
            },
            { once: true }
          );
        }
      }

      sendResponse({ ok: true, ...result });
      return false;
    }

    if (message.type === 'REVOLT_AUTOFILL_TOTP') {
      const detected = detectAuthFieldsInRoot(document);
      const filled = fillTotpCode(detected, message.code);
      sendResponse({ ok: true, filledTotp: filled });
      return false;
    }

    return false;
  });
}
