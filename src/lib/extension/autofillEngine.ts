/**
 * Revolt Pass - Browser Extension DOM Autofill & 2FA Engine (Milestone v2.1 / ADR-018)
 *
 * Detects login forms (`input[type="password"]`, username/email inputs) and
 * 2FA challenge inputs (`input[autocomplete="one-time-code"]`), injects matched
 * credentials using framework-compatible native value setters, and coordinates
 * post-submit 2FA code injection/copying.
 */

export interface DetectedAuthForm {
  formElement: HTMLFormElement | null;
  usernameInput: HTMLInputElement | null;
  passwordInput: HTMLInputElement | null;
  totpInput: HTMLInputElement | null;
}

export interface PendingTotpContinuation {
  origin: string;
  itemId: string;
  expiresAt: number;
}

export const POST_SUBMIT_TOTP_TTL_MS = 60_000;

const USERNAME_SELECTORS = [
  'input[autocomplete="username"]',
  'input[autocomplete="email"]',
  'input[type="email"]',
  'input[name*="user" i]',
  'input[name*="login" i]',
  'input[name*="email" i]',
  'input[id*="user" i]',
  'input[id*="login" i]',
  'input[id*="email" i]',
  'input[type="text"]',
];

const TOTP_SELECTORS = [
  'input[autocomplete="one-time-code"]',
  'input[name*="totp" i]',
  'input[name*="otp" i]',
  'input[name*="2fa" i]',
  'input[name*="mfa" i]',
  'input[name*="verification_code" i]',
  'input[id*="totp" i]',
  'input[id*="otp" i]',
  'input[id*="2fa" i]',
  'input[id*="two-factor" i]',
];

function isVisibleAndEditable(input: HTMLInputElement): boolean {
  if (input.disabled || input.readOnly || input.type === 'hidden' || input.hidden) {
    return false;
  }
  if (input.getAttribute('aria-hidden') === 'true') {
    return false;
  }
  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    try {
      const style = window.getComputedStyle(input);
      if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
        return false;
      }
    } catch {
      // Ignore detached node errors
    }
  }
  return true;
}

export interface QueryableRoot {
  querySelectorAll<E extends Element = Element>(selectors: string): NodeListOf<E>;
}

/**
 * Inspects a Document or Element root to locate active login and/or 2FA input fields.
 */
export function detectAuthFieldsInRoot(
  root: QueryableRoot
): DetectedAuthForm {
  const passwordInputs = Array.from(
    root.querySelectorAll<HTMLInputElement>('input[type="password"]')
  ).filter(isVisibleAndEditable);

  const passwordInput = passwordInputs[0] ?? null;
  const formElement = passwordInput?.form ?? null;
  const searchScope: QueryableRoot = formElement ?? root;

  let usernameInput: HTMLInputElement | null = null;
  if (passwordInput) {
    for (const selector of USERNAME_SELECTORS) {
      const candidates = Array.from(
        searchScope.querySelectorAll<HTMLInputElement>(selector)
      ).filter((el) => el !== passwordInput && isVisibleAndEditable(el));
      if (candidates.length > 0) {
        usernameInput = candidates[0];
        break;
      }
    }
  } else {
    // Support 2-step username-first login pages (e.g. Google, Microsoft, Okta)
    // using explicit username/email selectors (never matching generic input[type="text"])
    const explicitUsernameSelectors = USERNAME_SELECTORS.slice(0, -1);
    for (const selector of explicitUsernameSelectors) {
      const candidates = Array.from(
        root.querySelectorAll<HTMLInputElement>(selector)
      ).filter(isVisibleAndEditable);
      if (candidates.length > 0) {
        usernameInput = candidates[0];
        break;
      }
    }
  }

  const resolvedForm = formElement ?? usernameInput?.form ?? null;

  let totpInput: HTMLInputElement | null = null;
  for (const selector of TOTP_SELECTORS) {
    const candidates = Array.from(
      root.querySelectorAll<HTMLInputElement>(selector)
    ).filter(
      (el) =>
        el !== passwordInput &&
        el !== usernameInput &&
        isVisibleAndEditable(el)
    );
    if (candidates.length > 0) {
      totpInput = candidates[0];
      break;
    }
  }

  return {
    formElement: resolvedForm,
    usernameInput,
    passwordInput,
    totpInput,
  };
}

/**
 * Sets an `<input>` value using the native prototype descriptor so React, Vue,
 * and Angular state trackers observe the change.
 */
export function fillInputElementValue(
  input: HTMLInputElement,
  value: string
): void {
  const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    'value'
  )?.set;

  if (nativeInputValueSetter) {
    nativeInputValueSetter.call(input, value);
  } else {
    input.value = value;
  }

  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
}

/**
 * Populates a detected login form with username and/or password.
 */
export function fillLoginCredentials(
  detected: DetectedAuthForm,
  credentials: { username?: string; password?: string }
): { filledUsername: boolean; filledPassword: boolean } {
  let filledUsername = false;
  let filledPassword = false;

  if (detected.usernameInput && credentials.username) {
    fillInputElementValue(detected.usernameInput, credentials.username);
    filledUsername = true;
  }

  if (detected.passwordInput && credentials.password) {
    fillInputElementValue(detected.passwordInput, credentials.password);
    filledPassword = true;
  }

  return { filledUsername, filledPassword };
}

/**
 * Populates a detected 2FA/OTP input field with a 6-digit TOTP code.
 */
export function fillTotpCode(
  detected: DetectedAuthForm,
  totpCode: string
): boolean {
  if (!detected.totpInput || !totpCode) {
    return false;
  }
  fillInputElementValue(detected.totpInput, totpCode);
  return true;
}

/**
 * Creates a short-lived post-submit continuation descriptor so that immediately after
 * a login form is submitted, the extension can auto-fill or copy the 6-digit 2FA token
 * on the same origin.
 */
export function createPostSubmitTotpContinuation(
  tabUrl: string,
  itemId: string,
  nowMs = Date.now()
): PendingTotpContinuation | null {
  try {
    const origin = new URL(tabUrl).origin;
    return {
      origin,
      itemId,
      expiresAt: nowMs + POST_SUBMIT_TOTP_TTL_MS,
    };
  } catch {
    return null;
  }
}

/**
 * Validates whether a pending post-submit 2FA continuation is still valid
 * and strictly matches the current page origin.
 */
export function isContinuationValidForUrl(
  continuation: PendingTotpContinuation | null,
  currentTabUrl: string,
  nowMs = Date.now()
): boolean {
  if (!continuation) return false;
  if (nowMs >= continuation.expiresAt) return false;
  try {
    const currentOrigin = new URL(currentTabUrl).origin;
    return currentOrigin === continuation.origin;
  } catch {
    return false;
  }
}
