/**
 * Zero-Knowledge REST API Router for Cloudflare Workers / Pages Functions.
 * Implements strict security headers, uniform error handling, active session management,
 * passkey registry, and optimistic concurrency control.
 */

import type {
  Env,
  ApiResponse,
  RegisterRequestBody,
  RegisterEcdhKeyRequestBody,
  CreateSharedItemRequestBody,
  UpdateSharedItemRequestBody,
  SharedItemDbRecord,
  VaultUpdateRequestBody,
  SessionItem,
  PasskeyRecord,
  AuditLogRecord,
  CreateSessionRequestBody,
  RegisterPasskeyRequestBody,
  UpdateSessionRequestBody,
  UpdatePasskeyRequestBody,
  UpgradeKdfRequestBody,
  PushSubscriptionRequestBody,
  UserNotificationSettingsRecord,
  UpdateNotificationSettingsRequestBody,
  TestEmailRequestBody,
  VaultSnapshotRecord,
  FolderRecord,
  CreateFolderRequestBody,
  UpsertDuressEnvelopeRequestBody,
} from './types.ts';
import { getOrCreateVapidKeys, sendWebPushNotification } from './push.ts';
import { dispatchEmailAlert } from './email.ts';


/**
 * FIX-03 (v1.3.1): Returns security headers with domain-restricted CORS.
 * Uses APP_DOMAIN env var when set; falls back to '*' only for dev/self-hosted instances
 * where APP_DOMAIN is not configured. Pass `env` from all authenticated API handlers.
 */
function getSecurityHeaders(env?: Env): Record<string, string> {
  return {
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Access-Control-Allow-Origin': env?.APP_DOMAIN || '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-User-Id, X-Session-Token, If-None-Match',
    'Access-Control-Expose-Headers': 'X-New-Session-Token, ETag',
  };
}

const TRUSTED_WEB_PUSH_HOST_SUFFIXES = [
  'fcm.googleapis.com',
  'android.googleapis.com',
  'updates.push.services.mozilla.com',
  'push.services.mozilla.com',
  'web.push.apple.com',
  'push.apple.com',
  'notify.windows.com',
  'wns.windows.com',
  'push.api.opera.com',
];

function isSafeExternalHttpsUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    if (parsed.port && parsed.port !== '443') return false;
    const host = parsed.hostname.toLowerCase();
    if (!host || !host.includes('.')) return false;
    // Block IPv4/IPv6 literals and local/internal domains (SSRF mitigation)
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) return false;
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.arpa')
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function isAllowedWebPushEndpoint(rawEndpoint: string): boolean {
  if (!isSafeExternalHttpsUrl(rawEndpoint)) return false;
  try {
    const host = new URL(rawEndpoint).hostname.toLowerCase();
    return TRUSTED_WEB_PUSH_HOST_SUFFIXES.some(
      (suffix) => host === suffix || host.endsWith(`.${suffix}`)
    );
  } catch {
    return false;
  }
}

/**
 * Generates a JSON response with embedded security headers.
 * Pass `env` to enable domain-restricted CORS (FIX-03).
 */
export function jsonResponse<T>(
  data: ApiResponse<T>,
  status = 200,
  extraHeaders: Record<string, string> = {},
  env?: Env
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json',
    ...getSecurityHeaders(env),
    ...extraHeaders,
  });

  return new Response(JSON.stringify(data), {
    status,
    headers,
  });
}

/**
 * Generates a standardized error response.
 * Pass `env` to enable domain-restricted CORS (FIX-03).
 */
export function errorResponse(
  code: string,
  message: string,
  status = 400,
  details?: unknown,
  env?: Env
): Response {
  return jsonResponse(
    {
      success: false,
      error: {
        code,
        message,
        details,
      },
      timestamp: Date.now(),
    },
    status,
    {},
    env
  );
}


/**
 * Hashes a raw session token using SHA-256 for secure server-side storage.
 */
export async function hashToken(token: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(token);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Constant-time string comparison to prevent timing side-channels when verifying hashes.
 */
function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Decodes a Base64 string into byte length without throwing on invalid padding.
 */
function getBase64ByteLength(b64: string): number | null {
  try {
    const bin = atob(b64);
    return bin.length;
  } catch {
    return null;
  }
}

/**
 * Generates a cryptographically random session token (64 hex characters).
 */
export function generateToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Parses User-Agent header into a clean, human-readable device string.
 */
export function parseDeviceName(userAgent?: string | null): string {
  if (!userAgent || !userAgent.trim()) {
    return "Dispositivo desconocido";
  }

  const ua = userAgent;

  // iPhone and iPad must be evaluated BEFORE macOS, since iOS user agents include "like Mac OS X".
  // Android must be evaluated BEFORE Linux, since its user agent includes "Linux; Android".
  let os = "Dispositivo";
  if (ua.includes("iPhone")) {
    os = "iPhone";
  } else if (ua.includes("iPad")) {
    os = "iPad";
  } else if (ua.includes("Android")) {
    os = "Android";
  } else if (ua.includes("Windows")) {
    os = "Windows";
  } else if (ua.includes("Macintosh") || ua.includes("Mac OS X")) {
    os = "macOS";
  } else if (ua.includes("CrOS")) {
    os = "ChromeOS";
  } else if (ua.includes("Linux")) {
    os = "Linux";
  }

  // Opera, Edge and Samsung Internet must be evaluated BEFORE Chrome (they all include "Chrome/").
  // Firefox on iOS uses "FxiOS/" and Chrome on iOS uses "CriOS/".
  // Chrome must be evaluated BEFORE Safari (Chrome includes "Safari/").
  let browser = "Navegador";
  if (ua.includes("RevoltPass-CLI/")) {
    browser = "rpctl CLI";
  } else if (
    ua.includes("OPR/") ||
    ua.includes("OPT/") ||
    ua.includes("Opera/") ||
    ua.includes("OPRGX/")
  ) {
    browser = "Opera";
  } else if (
    ua.includes("Edg/") ||
    ua.includes("Edge/") ||
    ua.includes("EdgiOS/") ||
    ua.includes("EdgA/")
  ) {
    browser = "Edge";
  } else if (ua.includes("SamsungBrowser/")) {
    browser = "Samsung Internet";
  } else if (ua.includes("Firefox/") || ua.includes("FxiOS/")) {
    browser = "Firefox";
  } else if (ua.includes("Chrome/") || ua.includes("CriOS/")) {
    browser = "Chrome";
  } else if (ua.includes("Safari/") || ua.includes("Safari")) {
    browser = "Safari";
  }

  if (os === "Dispositivo" && browser === "Navegador") {
    return "Dispositivo desconocido";
  }

  return `${os} · ${browser}`;
}

/**
 * Extracts the user country code from Cloudflare request headers or cf properties.
 */
function getIpCountry(request: Request): string | undefined {
  return request.headers.get('CF-IPCountry') || (request as unknown as { cf?: { country?: string } }).cf?.country || undefined;
}

/**
 * FIX-02 (v1.3.1): Applies rate limit check for a given key.
 * Returns a 429 error Response if limit is exceeded, null otherwise.
 * Degrades gracefully when RATE_LIMITER binding is not configured.
 */
async function applyRateLimit(
  key: string,
  env: Env
): Promise<Response | null> {
  if (!env.RATE_LIMITER) return null;
  const { success } = await env.RATE_LIMITER.limit({ key });
  if (!success) {
    return jsonResponse(
      {
        success: false,
        error: { code: 'RATE_LIMITED', message: 'Demasiadas solicitudes. Intentá nuevamente en un momento.' },
        timestamp: Date.now(),
      },
      429,
      { 'Retry-After': '60' },
      env
    );
  }
  return null;
}

/**
 * FIX-04 (v1.3.1 / v1.4.0): Rotates session token — preserves previous token hash in prev_token_hash,
 * generates a new token_hash, updates D1, and returns the new plaintext token.
 * The caller adds it to the response as X-New-Session-Token.
 */
async function rotateSessionToken(sessionId: string, env: Env): Promise<string | null> {
  try {
    const newToken = generateToken();
    const newTokenHash = await hashToken(newToken);
    const newExpiresAt = Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60; // sliding 30d
    await env.DB.prepare(
      'UPDATE sessions SET prev_token_hash = token_hash, token_hash = ?, expires_at = ?, last_active_at = unixepoch() WHERE id = ?'
    )
      .bind(newTokenHash, newExpiresAt, sessionId)
      .run();
    return newToken;
  } catch {
    // Non-fatal: if rotation fails, the old token remains valid until it expires
    return null;
  }
}

/**
 * FIX-04 (v1.3.1 / v1.4.0): If a valid session token is provided, throttles and rotates it,
 * returning the new plaintext token string to be sent in X-New-Session-Token.
 */
async function rotateSessionOnRequest(
  request: Request,
  env: Env,
  userId: string
): Promise<string | null> {
  const sessionToken = request.headers.get('X-Session-Token');
  if (!sessionToken) return null;

  const tokenHash = await hashToken(sessionToken);
  const session = await env.DB.prepare(
    'SELECT id FROM sessions WHERE (token_hash = ? OR prev_token_hash = ?) AND user_id = ? AND is_revoked = 0'
  )
    .bind(tokenHash, tokenHash, userId)
    .first<{ id: string }>();

  if (!session) return null;

  return rotateSessionToken(session.id, env);
}


/**
 * Validates the provided session token if present.
 * Accepts both current token_hash and prev_token_hash (grace window during sliding rotation).
 * If revoked or expired, returns an HTTP 401 error response.
 * Also applies sliding session logic: updates last_active_at and extends expires_at by 30 days.
 */
async function checkSessionValidity(
  request: Request,
  env: Env,
  userId: string
): Promise<Response | null> {
  const sessionToken = request.headers.get('X-Session-Token');
  if (!sessionToken) {
    return errorResponse(
      'MISSING_SESSION_TOKEN',
      'Autenticación requerida: cabecera X-Session-Token ausente.',
      401,
      undefined,
      env
    );
  }

  const tokenHash = await hashToken(sessionToken);
  const session = await env.DB.prepare(
    'SELECT id, user_id, is_revoked, expires_at FROM sessions WHERE (token_hash = ? OR prev_token_hash = ?)'
  )
    .bind(tokenHash, tokenHash)
    .first<{ id: string; user_id: string; is_revoked: number; expires_at: number }>();

  if (!session || session.is_revoked === 1 || session.user_id !== userId) {
    return errorResponse(
      'SESSION_REVOKED',
      'Sesión revocada o inválida. Por favor, vuelva a iniciar sesión.',
      401,
      undefined,
      env
    );
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (session.expires_at < nowSeconds) {
    return errorResponse('SESSION_EXPIRED', 'La sesión ha expirado', 401, undefined, env);
  }

  // Sliding session: refresh last_active_at and extend expires_at by 30 days
  const slidingExpiresAt = nowSeconds + 30 * 24 * 60 * 60;
  try {
    await env.DB.prepare('UPDATE sessions SET last_active_at = unixepoch(), expires_at = ? WHERE id = ?')
      .bind(slidingExpiresAt, session.id)
      .run();
  } catch {
    // Non-fatal if update fails
  }

  return null;
}

export interface SecurityAlertEvent {
  type: 'NEW_COUNTRY' | 'NEW_SESSION' | 'PASSKEY_ADDED' | 'SESSION_REVOKED' | 'DURESS_ALERT';
  titleEs: string;
  titleEn: string;
  bodyEs: string;
  bodyEn: string;
  deviceName?: string;
  ipCountry?: string;
}

/**
 * Dispatches proactive push and BYOK email alerts for security events.
 * Executes gracefully and never throws or breaks the core transaction.
 */
export async function triggerSecurityAlert(
  env: Env,
  userId: string,
  event: SecurityAlertEvent
): Promise<void> {
  try {
    // 1. Fetch user notification preferences
    const settings = await env.DB.prepare(
      'SELECT * FROM user_notification_settings WHERE user_id = ?'
    )
      .bind(userId)
      .first<UserNotificationSettingsRecord>();

    const pushEnabled = settings ? settings.push_enabled === 1 : true;
    const emailEnabled = settings ? settings.email_enabled === 1 : false;

    // Check specific event filters
    if (settings) {
      if (event.type === 'NEW_COUNTRY' && settings.notify_new_country === 0) return;
      if (event.type === 'NEW_SESSION' && settings.notify_new_session === 0) return;
      if (event.type === 'PASSKEY_ADDED' && settings.notify_passkey_added === 0) return;
      if (event.type === 'SESSION_REVOKED' && settings.notify_session_revoked === 0) return;
    }

    // 2. Dispatch Web Push to all active subscriptions
    if (pushEnabled) {
      const subs = await env.DB.prepare(
        'SELECT id, endpoint, p256dh, auth FROM push_subscriptions WHERE user_id = ?'
      )
        .bind(userId)
        .all<{ id: string; endpoint: string; p256dh: string; auth: string }>();

      if (subs.results && subs.results.length > 0) {
        for (const sub of subs.results) {
          const res = await sendWebPushNotification(env, sub, {
            title: `🛡️ Revolt Pass: ${event.titleEs}`,
            body: event.bodyEs,
            eventType: event.type,
            timestamp: Date.now(),
          });
          if (res.expired) {
            await env.DB.prepare('DELETE FROM push_subscriptions WHERE id = ?')
              .bind(sub.id)
              .run();
          }
        }
      }
    }

    // 3. Dispatch Email Alert if enabled
    if (emailEnabled && settings?.destination_email) {
      await dispatchEmailAlert(env, {
        to: settings.destination_email,
        provider: settings.email_provider || 'resend',
        resendApiKey: settings.resend_api_key || undefined,
        resendFromEmail: settings.resend_from_email || undefined,
        title: `Alerta de Seguridad: ${event.titleEs}`,
        eventType: event.titleEs,
        deviceName: event.deviceName,
        ipCountry: event.ipCountry,
        timestamp: Date.now(),
      });
    }
  } catch {
    // Proactive alerts must never crash the main transaction
  }
}

/**
 * Main REST API request handler.
 */
export async function handleApiRequest(request: Request, env: Env): Promise<Response> {
  // Handle CORS preflight (OPTIONS)
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: new Headers(getSecurityHeaders(env)),
    });
  }


  const url = new URL(request.url);
  const path = url.pathname;

  try {
    // -----------------------------------------------------------------------
    // GET /api/time: Clock synchronization for Time Drift Compensation
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/time' || path === '/api/v1/time')) {
      return jsonResponse(
        {
          success: true,
          data: {
            server_time_utc: Date.now(),
          },
          timestamp: Date.now(),
        },
        200,
        { 'Cache-Control': 'no-store' },
        env
      );
    }

    // -----------------------------------------------------------------------
    // GET /api/pwned-check: k-Anonymity edge proxy for HaveIBeenPwned
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/pwned-check' || path === '/api/v1/pwned-check')) {
      const prefix = url.searchParams.get('prefix')?.trim().toUpperCase();

      if (!prefix || !/^[0-9A-F]{5}$/.test(prefix)) {
        return errorResponse(
          'INVALID_PREFIX',
          'El parámetro prefix es obligatorio y debe contener exactamente 5 caracteres hexadecimales (SHA-1)',
          400
        );
      }

      try {
        const hibpUrl = `https://api.pwnedpasswords.com/range/${prefix}`;
        const hibpResponse = await fetch(hibpUrl, {
          headers: {
            'User-Agent': 'RevoltPass-SecurityScanner/1.3',
            'Add-Padding': 'true',
          },
        });

        if (!hibpResponse.ok) {
          return errorResponse(
            'UPSTREAM_SERVICE_ERROR',
            'Error al consultar el servicio de verificación de filtraciones HaveIBeenPwned',
            502
          );
        }

        const rangeData = await hibpResponse.text();

        return jsonResponse(
          {
            success: true,
            data: {
              prefix,
              range: rangeData,
            },
            timestamp: Date.now(),
          },
          200,
          {
            'Cache-Control': 'public, max-age=86400, s-maxage=86400, stale-while-revalidate=43200',
          }
        );
      } catch (err: unknown) {
        return errorResponse(
          'UPSTREAM_FETCH_FAILED',
          'No se pudo conectar con el servicio HaveIBeenPwned',
          502,
          err instanceof Error ? err.message : String(err)
        );
      }
    }

    // -----------------------------------------------------------------------
    // POST /api/auth/register: Atomic initial registration of user and vault
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/auth/register' || path === '/api/v1/auth/register')) {
      // FIX-02 (v1.3.1): Rate limiting on registration to prevent automated spam
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const rateLimitError = await applyRateLimit(`register:${ip}`, env);
      if (rateLimitError) return rateLimitError;

      let body: RegisterRequestBody & { device_name?: string };
      try {
        body = (await request.json()) as RegisterRequestBody & { device_name?: string };
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }


      const { username, kdf_salt, kdf_algorithm = 'argon2id', encrypted_blob, iv, passkey_credential_id, device_name } = body;

      if (!username || !kdf_salt || !encrypted_blob || !iv) {
        return errorResponse(
          'MISSING_REQUIRED_FIELDS',
          'Los campos username, kdf_salt, encrypted_blob e iv son obligatorios',
          400
        );
      }

      const cleanUsername = username.trim().toLowerCase();
      if (cleanUsername.length < 3) {
        return errorResponse('INVALID_USERNAME', 'El nombre de usuario debe tener al menos 3 caracteres', 400);
      }

      // 1. Check if user already exists (NOCASE)
      const existingUser = await env.DB.prepare(
        'SELECT id FROM users WHERE username = ? COLLATE NOCASE'
      )
        .bind(cleanUsername)
        .first<{ id: string }>();

      if (existingUser) {
        return errorResponse(
          'USERNAME_ALREADY_EXISTS',
          `El nombre de usuario "${cleanUsername}" ya se encuentra registrado`,
          409
        );
      }

      // 2. Generate canonical user UUID and initial session token
      const userId = `usr_${crypto.randomUUID()}`;
      const sessionToken = generateToken();
      const tokenHash = await hashToken(sessionToken);
      const sessionId = `ses_${crypto.randomUUID()}`;
      const resolvedDeviceName = device_name || parseDeviceName(request.headers.get('User-Agent'));
      const userAgent = request.headers.get('User-Agent') || null;
      const ipCountry = getIpCountry(request) || null;
      const sessionExpiresAt = Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60; // 30 days

      // 3. Atomically insert user, initial vault, session, and audit logs into Cloudflare D1
      const batchStatements = [
        env.DB.prepare(
          `INSERT INTO users (id, username, kdf_salt, kdf_algorithm, passkey_credential_id, created_at, updated_at) 
           VALUES (?, ?, ?, ?, ?, unixepoch(), unixepoch())`
        ).bind(userId, cleanUsername, kdf_salt, kdf_algorithm, passkey_credential_id || null),
        env.DB.prepare(
          `INSERT INTO vaults (user_id, encrypted_blob, iv, version, updated_at) 
           VALUES (?, ?, ?, 1, unixepoch())`
        ).bind(userId, encrypted_blob, iv),
        env.DB.prepare(
          `INSERT INTO sessions (id, user_id, token_hash, device_name, user_agent, ip_country, last_active_at, created_at, expires_at, is_revoked)
           VALUES (?, ?, ?, ?, ?, ?, unixepoch(), unixepoch(), ?, 0)`
        ).bind(sessionId, userId, tokenHash, resolvedDeviceName, userAgent, ipCountry, sessionExpiresAt),
        env.DB.prepare(
          `INSERT INTO sync_logs (user_id, action, client_version, server_version, ip_country, created_at) 
           VALUES (?, 'REGISTER', 1, 1, ?, unixepoch())`
        ).bind(userId, ipCountry),
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
           VALUES (?, 'REGISTER', ?, ?, ?, unixepoch())`
        ).bind(userId, resolvedDeviceName, ipCountry, JSON.stringify({ session_id: sessionId })),
      ];

      if (passkey_credential_id) {
        batchStatements.push(
          env.DB.prepare(
            `INSERT INTO passkeys (id, user_id, name, device_name, created_at, is_revoked)
             VALUES (?, ?, ?, ?, unixepoch(), 0)`
          ).bind(passkey_credential_id, userId, 'Windows Hello / Dispositivo Principal', resolvedDeviceName)
        );
      }

      if (body.ecdh_public_key && body.ecdh_public_key.trim()) {
        batchStatements.push(
          env.DB.prepare(
            'UPDATE users SET ecdh_public_key = ? WHERE id = ?'
          ).bind(body.ecdh_public_key.trim(), userId)
        );
      }

      if (body.auth_key && body.auth_key.trim()) {
        const authVerifierHash = await hashToken(body.auth_key.trim());
        batchStatements.push(
          env.DB.prepare(
            'UPDATE users SET auth_verifier_hash = ? WHERE id = ?'
          ).bind(authVerifierHash, userId)
        );
      }

      if (body.wrapped_ecdh_private_key && body.wrapped_ecdh_private_key.trim()) {
        batchStatements.push(
          env.DB.prepare(
            'UPDATE users SET wrapped_ecdh_private_key = ? WHERE id = ?'
          ).bind(body.wrapped_ecdh_private_key.trim(), userId)
        );
      }

      if (body.duress_envelope && body.duress_envelope.trim()) {
        batchStatements.push(
          env.DB.prepare(
            'UPDATE users SET duress_envelope = ? WHERE id = ?'
          ).bind(body.duress_envelope.trim(), userId)
        );
      }

      await env.DB.batch(batchStatements);

      return jsonResponse(
        {
          success: true,
          data: {
            user_id: userId,
            version: 1,
            session_token: sessionToken,
            updated_at: Math.floor(Date.now() / 1000),
          },
          timestamp: Date.now(),
        },
        201
      );
    }

    // -----------------------------------------------------------------------
    // GET /api/auth/salt: Retrieve kdf_salt for client-side key derivation
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/auth/salt' || path === '/api/v1/auth/salt')) {
      // FIX-02 (v1.3.1): Rate limiting on salt endpoint to mitigate username enumeration
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const rateLimitError = await applyRateLimit(`salt:${ip}`, env);
      if (rateLimitError) return rateLimitError;

      const usernameParam = url.searchParams.get('username');

      if (!usernameParam || !usernameParam.trim()) {
        return errorResponse('MISSING_USERNAME', 'El parámetro "username" es obligatorio', 400);
      }

      const cleanUsername = usernameParam.trim().toLowerCase();
      const user = await env.DB.prepare(
        'SELECT id, kdf_salt, kdf_algorithm, passkey_credential_id FROM users WHERE username = ? COLLATE NOCASE'
      )
        .bind(cleanUsername)
        .first<{ id: string; kdf_salt: string; kdf_algorithm: string | null; passkey_credential_id: string | null }>();

      if (!user) {
        return errorResponse('USER_NOT_FOUND', `Usuario "${cleanUsername}" no encontrado`, 404);
      }

      return jsonResponse({
        success: true,
        data: {
          user_id: user.id,
          kdf_salt: user.kdf_salt,
          kdf_algorithm: user.kdf_algorithm || 'pbkdf2',
          has_passkey: !!user.passkey_credential_id,
        },
        timestamp: Date.now(),
      });
    }

    // -----------------------------------------------------------------------
    // POST /api/auth/session: Generate or refresh active session upon login / unlock
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/auth/session' || path === '/api/v1/auth/session')) {
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const rateLimitError = await applyRateLimit(`session:${ip}`, env);
      if (rateLimitError) return rateLimitError;

      let body: CreateSessionRequestBody & {
        user_id?: string;
        username?: string;
        session_token?: string;
        passkey_id?: string;
      } = {};
      try {
        body = (await request.json()) as CreateSessionRequestBody & {
          user_id?: string;
          username?: string;
          session_token?: string;
          passkey_id?: string;
        };
      } catch {
        // Body is optional
      }

      const headerUserId = request.headers.get('X-User-Id');
      let targetUserId = headerUserId || body.user_id;

      if (!targetUserId && body.username) {
        const cleanUsername = body.username.trim().toLowerCase();
        const user = await env.DB.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE')
          .bind(cleanUsername)
          .first<{ id: string }>();
        if (user) {
          targetUserId = user.id;
        }
      }

      if (!targetUserId) {
        return errorResponse('UNAUTHORIZED', 'Identificador de usuario requerido', 401, undefined, env);
      }

      const providedToken = request.headers.get('X-Session-Token') || body.session_token;
      const resolvedDeviceName = body.device_name || parseDeviceName(request.headers.get('User-Agent'));
      const userAgent = request.headers.get('User-Agent') || null;
      const ipCountry = getIpCountry(request) || null;
      const nowEpoch = Math.floor(Date.now() / 1000);
      const sessionExpiresAt = nowEpoch + 30 * 24 * 60 * 60; // 30 days

      // 1. If client provided a session token, check if it's currently active and unrevoked
      if (providedToken) {
        const tokenHash = await hashToken(providedToken);
        const existingSession = await env.DB.prepare(
          `SELECT id, user_id, device_name, user_agent, ip_country, last_active_at, created_at, expires_at, is_revoked
           FROM sessions 
           WHERE (token_hash = ? OR prev_token_hash = ?) AND user_id = ? AND is_revoked = 0 AND expires_at > unixepoch()`
        )
          .bind(tokenHash, tokenHash, targetUserId)
          .first<SessionItem>();

        if (existingSession) {
          const updatedDeviceName = body.device_name?.trim() || existingSession.device_name;
          const userRecord = await env.DB.prepare('SELECT id, auth_verifier_hash FROM users WHERE id = ?')
            .bind(targetUserId)
            .first<{ id: string; auth_verifier_hash?: string | null }>();

          let verifierEnrolled = Boolean(userRecord?.auth_verifier_hash);
          const batchStatements = [
            env.DB.prepare(
              `UPDATE sessions 
               SET last_active_at = unixepoch(), expires_at = ?, device_name = ?, user_agent = ?, ip_country = ?
               WHERE id = ?`
            ).bind(sessionExpiresAt, updatedDeviceName, userAgent, ipCountry, existingSession.id),
          ];

          if (body.passkey_id) {
            batchStatements.push(
              env.DB.prepare(
                'UPDATE passkeys SET last_used_at = unixepoch() WHERE id = ? AND user_id = ?'
              ).bind(body.passkey_id, targetUserId)
            );
          }

          // Enroll ZK auth verifier for legacy accounts once decrypted locally (ADR-020)
          if (userRecord && !userRecord.auth_verifier_hash && body.auth_key?.trim() && body.enroll_verifier) {
            const newVerifierHash = await hashToken(body.auth_key.trim());
            batchStatements.push(
              env.DB.prepare(
                'UPDATE users SET auth_verifier_hash = ? WHERE id = ?'
              ).bind(newVerifierHash, targetUserId)
            );
            verifierEnrolled = true;
          }

          await env.DB.batch(batchStatements);

          return jsonResponse({
            success: true,
            data: {
              session_token: providedToken,
              verifier_enrolled: verifierEnrolled,
              session: {
                ...existingSession,
                device_name: updatedDeviceName,
                user_agent: userAgent,
                ip_country: ipCountry,
                last_active_at: nowEpoch,
                expires_at: sessionExpiresAt,
                is_current: true,
              },
            },
            timestamp: Date.now(),
          }, 200, {}, env);
        }
      }

      // 2. Unauthenticated or expired token: Verify ZK auth_key against stored auth_verifier_hash (ADR-020)
      const userRecord = await env.DB.prepare(
        'SELECT id, auth_verifier_hash FROM users WHERE id = ?'
      )
        .bind(targetUserId)
        .first<{ id: string; auth_verifier_hash?: string | null }>();

      if (!userRecord) {
        return errorResponse('UNAUTHORIZED', 'Usuario no encontrado o no autorizado', 401, undefined, env);
      }

      const hasVerifier = Boolean(userRecord.auth_verifier_hash);
      if (hasVerifier && userRecord.auth_verifier_hash) {
        const providedAuthKey = body.auth_key?.trim();
        if (!providedAuthKey) {
          return errorResponse(
            'INVALID_CREDENTIALS',
            'Se requiere verificación criptográfica (auth_key) para iniciar sesión.',
            401,
            undefined,
            env
          );
        }
        const candidateHash = await hashToken(providedAuthKey);
        if (!constantTimeEqual(candidateHash, userRecord.auth_verifier_hash)) {
          return errorResponse(
            'INVALID_CREDENTIALS',
            'Credenciales maestras inválidas.',
            401,
            undefined,
            env
          );
        }
      }

      // If legacy account has no verifier yet, issue a short-lived (5m) bootstrap session
      // and do NOT overwrite any existing active session by User-Agent.
      const effectiveExpiresAt = hasVerifier ? sessionExpiresAt : nowEpoch + 300;

      // 2b. Only reuse an existing session by User-Agent + device_name when auth_verifier_hash is verified
      // Prevents Chrome PWA and MV3 Browser Extension (same User-Agent, different device_name) from clobbering each other
      if (hasVerifier && userAgent) {
        const existingDeviceSession = await env.DB.prepare(
          `SELECT id, user_id, device_name, user_agent, ip_country, last_active_at, created_at, expires_at, is_revoked
           FROM sessions 
           WHERE user_id = ? AND user_agent = ? AND device_name = ? AND is_revoked = 0 AND expires_at > unixepoch()
           ORDER BY last_active_at DESC
           LIMIT 1`
        )
          .bind(targetUserId, userAgent, resolvedDeviceName)
          .first<SessionItem>();

        if (existingDeviceSession) {
          const sessionToken = generateToken();
          const tokenHash = await hashToken(sessionToken);
          const updatedDeviceName = body.device_name?.trim() || existingDeviceSession.device_name;

          const batchStatements = [
            env.DB.prepare(
              `UPDATE sessions 
               SET prev_token_hash = token_hash, token_hash = ?, last_active_at = unixepoch(), expires_at = ?, device_name = ?, ip_country = ?
               WHERE id = ?`
            ).bind(tokenHash, effectiveExpiresAt, updatedDeviceName, ipCountry, existingDeviceSession.id),
          ];

          if (body.passkey_id) {
            batchStatements.push(
              env.DB.prepare(
                'UPDATE passkeys SET last_used_at = unixepoch() WHERE id = ? AND user_id = ?'
              ).bind(body.passkey_id, targetUserId)
            );
          }

          await env.DB.batch(batchStatements);

          return jsonResponse({
            success: true,
            data: {
              session_token: sessionToken,
              verifier_enrolled: true,
              session: {
                ...existingDeviceSession,
                device_name: updatedDeviceName,
                ip_country: ipCountry,
                last_active_at: nowEpoch,
                expires_at: effectiveExpiresAt,
                is_current: true,
              },
            },
            timestamp: Date.now(),
          }, 200, {}, env);
        }
      }

      // Check prior active sessions to determine if country or device is new
      const priorSessions = await env.DB.prepare(
        'SELECT ip_country FROM sessions WHERE user_id = ? AND is_revoked = 0'
      )
        .bind(targetUserId)
        .all<{ ip_country: string | null }>();

      const hasPrior = priorSessions.results && priorSessions.results.length > 0;
      const isNewCountry = hasPrior && ipCountry && !priorSessions.results.some((s) => s.ip_country === ipCountry);

      // 3. Completely new session creation
      const sessionToken = generateToken();
      const tokenHash = await hashToken(sessionToken);
      const sessionId = `ses_${crypto.randomUUID()}`;

      const batchStatements = [
        env.DB.prepare(
          `INSERT INTO sessions (id, user_id, token_hash, device_name, user_agent, ip_country, last_active_at, created_at, expires_at, is_revoked)
           VALUES (?, ?, ?, ?, ?, ?, unixepoch(), unixepoch(), ?, 0)`
        ).bind(sessionId, targetUserId, tokenHash, resolvedDeviceName, userAgent, ipCountry, effectiveExpiresAt),
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
           VALUES (?, 'LOGIN', ?, ?, ?, unixepoch())`
        ).bind(targetUserId, resolvedDeviceName, ipCountry, JSON.stringify({ session_id: sessionId })),
      ];

      if (body.passkey_id) {
        batchStatements.push(
          env.DB.prepare(
            'UPDATE passkeys SET last_used_at = unixepoch() WHERE id = ? AND user_id = ?'
          ).bind(body.passkey_id, targetUserId)
        );
      }

      await env.DB.batch(batchStatements);

      if (hasPrior) {
        if (isNewCountry) {
          triggerSecurityAlert(env, targetUserId, {
            type: 'NEW_COUNTRY',
            titleEs: 'Nuevo país detectado',
            titleEn: 'New country detected',
            bodyEs: `Inicio de sesión desde ${ipCountry} (${resolvedDeviceName})`,
            bodyEn: `Login from ${ipCountry} (${resolvedDeviceName})`,
            deviceName: resolvedDeviceName,
            ipCountry,
          });
        } else {
          triggerSecurityAlert(env, targetUserId, {
            type: 'NEW_SESSION',
            titleEs: 'Nuevo dispositivo conectado',
            titleEn: 'New device connected',
            bodyEs: `Se inició sesión en ${resolvedDeviceName}`,
            bodyEn: `Session started on ${resolvedDeviceName}`,
            deviceName: resolvedDeviceName,
            ipCountry: ipCountry || undefined,
          });
        }
      }

      return jsonResponse({
        success: true,
        data: {
          session_token: sessionToken,
          verifier_enrolled: hasVerifier,
          session: {
            id: sessionId,
            user_id: targetUserId,
            device_name: resolvedDeviceName,
            user_agent: userAgent,
            ip_country: ipCountry,
            last_active_at: nowEpoch,
            created_at: nowEpoch,
            expires_at: effectiveExpiresAt,
            is_revoked: 0,
            is_current: true,
          },
        },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // GET /api/sessions: List active sessions for user (deduplicated)
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/sessions' || path === '/api/v1/sessions')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const { results } = await env.DB.prepare(
        `SELECT id, user_id, device_name, user_agent, ip_country, last_active_at, created_at, expires_at, is_revoked
         FROM sessions 
         WHERE user_id = ? AND is_revoked = 0 AND expires_at > unixepoch()
         ORDER BY last_active_at DESC`
      )
        .bind(userId)
        .all<SessionItem>();

      let currentSessionId: string | null = null;
      const sessionToken = request.headers.get('X-Session-Token');
      if (sessionToken) {
        const tokenHash = await hashToken(sessionToken);
        const cur = await env.DB.prepare('SELECT id FROM sessions WHERE (token_hash = ? OR prev_token_hash = ?)')
          .bind(tokenHash, tokenHash)
          .first<{ id: string }>();
        if (cur) currentSessionId = cur.id;
      }

      // Deduplicate active sessions with identical user_agent (keep current or newest)
      const seenAgents = new Set<string>();
      const deduplicatedSessions: SessionItem[] = [];
      const staleDuplicateIds: string[] = [];

      for (const s of results || []) {
        const key = s.user_agent ? `${s.device_name}::${s.user_agent}` : s.id;
        const isCurrent = s.id === currentSessionId;
        if (isCurrent) {
          deduplicatedSessions.push({ ...s, is_current: true });
          seenAgents.add(key);
        } else if (!seenAgents.has(key)) {
          deduplicatedSessions.push({ ...s, is_current: false });
          seenAgents.add(key);
        } else {
          staleDuplicateIds.push(s.id);
        }
      }

      // Automatically clean up stale duplicate sessions in background
      if (staleDuplicateIds.length > 0) {
        const cleanupBatches = staleDuplicateIds.map((id) =>
          env.DB.prepare('UPDATE sessions SET is_revoked = 1 WHERE id = ?').bind(id)
        );
        await env.DB.batch(cleanupBatches);
      }

      return jsonResponse({
        success: true,
        data: { sessions: deduplicatedSessions },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/sessions/revoke-others: Revoke all other sessions for user
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/sessions/revoke-others' || path === '/api/v1/sessions/revoke-others')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionToken = request.headers.get('X-Session-Token');
      if (!sessionToken) {
        return errorResponse('MISSING_SESSION_TOKEN', 'Cabecera X-Session-Token requerida para revocar otras sesiones', 400, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const currentHash = await hashToken(sessionToken);
      const currentSession = await env.DB.prepare(
        'SELECT id FROM sessions WHERE (token_hash = ? OR prev_token_hash = ?) AND user_id = ? AND is_revoked = 0'
      )
        .bind(currentHash, currentHash, userId)
        .first<{ id: string }>();

      if (!currentSession) {
        return errorResponse('SESSION_REVOKED', 'Sesión inválida', 401, undefined, env);
      }

      const revokeIpCountry = getIpCountry(request) || null;
      const revokeDeviceName = parseDeviceName(request.headers.get('User-Agent'));

      await env.DB.batch([
        env.DB.prepare(
          'UPDATE sessions SET is_revoked = 1 WHERE user_id = ? AND id != ? AND is_revoked = 0'
        ).bind(userId, currentSession.id),
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
           VALUES (?, 'REVOKE_OTHER_SESSIONS', ?, ?, ?, unixepoch())`
        ).bind(userId, revokeDeviceName, revokeIpCountry, JSON.stringify({ current_token_hash_prefix: currentHash.slice(0, 8) })),
      ]);

      triggerSecurityAlert(env, userId, {
        type: 'SESSION_REVOKED',
        titleEs: 'Sesiones remotas revocadas',
        titleEn: 'Remote sessions revoked',
        bodyEs: 'Se han cerrado todas las demás sesiones activas por seguridad.',
        bodyEn: 'All other active sessions have been terminated for security.',
        deviceName: revokeDeviceName,
        ipCountry: revokeIpCountry || undefined,
      });

      return jsonResponse({
        success: true,
        data: { message: 'Todas las demás sesiones han sido revocadas exitosamente' },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // DELETE /api/sessions/:id: Remote revocation of individual session
    // -----------------------------------------------------------------------
    const sessionMatch = path.match(/^\/api(?:\/v1)?\/sessions\/([^/]+)$/);
    if (request.method === 'DELETE' && sessionMatch) {
      const targetSessionId = decodeURIComponent(sessionMatch[1]);
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const sessionItem = await env.DB.prepare(
        'SELECT device_name FROM sessions WHERE id = ? AND user_id = ?'
      )
        .bind(targetSessionId, userId)
        .first<{ device_name?: string }>();

      const resolvedDevice = sessionItem?.device_name || parseDeviceName(request.headers.get('User-Agent'));

      await env.DB.batch([
        env.DB.prepare(
          'UPDATE sessions SET is_revoked = 1 WHERE id = ? AND user_id = ?'
        ).bind(targetSessionId, userId),
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, metadata, created_at)
           VALUES (?, 'SESSION_REVOKED', ?, ?, unixepoch())`
        ).bind(userId, resolvedDevice, JSON.stringify({ revoked_session_id: targetSessionId, device_name: resolvedDevice })),
      ]);

      triggerSecurityAlert(env, userId, {
        type: 'SESSION_REVOKED',
        titleEs: 'Sesión revocada remotamente',
        titleEn: 'Session revoked remotely',
        bodyEs: `La sesión en ${resolvedDevice} ha sido cerrada remotamente.`,
        bodyEn: `The session on ${resolvedDevice} was terminated remotely.`,
        deviceName: resolvedDevice,
        ipCountry: getIpCountry(request) || undefined,
      });


      return jsonResponse({
        success: true,
        data: { revoked_session_id: targetSessionId },
        timestamp: Date.now(),
      });
    }

    // -----------------------------------------------------------------------
    // PATCH /api/sessions/:id: Rename device / session
    // -----------------------------------------------------------------------
    if ((request.method === 'PATCH' || request.method === 'PUT') && sessionMatch) {
      const targetSessionId = decodeURIComponent(sessionMatch[1]);
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: UpdateSessionRequestBody;
      try {
        body = (await request.json()) as UpdateSessionRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400);
      }

      const newDeviceName = body.device_name?.trim();
      if (!newDeviceName) {
        return errorResponse('MISSING_DEVICE_NAME', 'El campo device_name es obligatorio', 400);
      }

      const existingSession = await env.DB.prepare(
        'SELECT id, device_name FROM sessions WHERE id = ? AND user_id = ? AND is_revoked = 0'
      )
        .bind(targetSessionId, userId)
        .first<{ id: string; device_name: string }>();

      if (!existingSession) {
        return errorResponse('SESSION_NOT_FOUND', 'La sesión especificada no existe o fue revocada', 404);
      }

      const previousDeviceName = existingSession.device_name;

      await env.DB.batch([
        env.DB.prepare(
          'UPDATE sessions SET device_name = ? WHERE id = ? AND user_id = ?'
        ).bind(newDeviceName, targetSessionId, userId),
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, metadata, created_at)
           VALUES (?, 'DEVICE_RENAMED', ?, ?, unixepoch())`
        ).bind(
          userId,
          newDeviceName,
          JSON.stringify({
            session_id: targetSessionId,
            previous_name: previousDeviceName,
            new_name: newDeviceName,
          })
        ),
      ]);

      return jsonResponse({
        success: true,
        data: {
          session_id: targetSessionId,
          device_name: newDeviceName,
        },
        timestamp: Date.now(),
      });
    }

    // -----------------------------------------------------------------------
    // GET /api/passkeys: List enrolled passkeys for user
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/passkeys' || path === '/api/v1/passkeys')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const { results } = await env.DB.prepare(
        `SELECT id, user_id, name, device_name, created_at, last_used_at, is_revoked
         FROM passkeys 
         WHERE user_id = ? AND is_revoked = 0 
         ORDER BY created_at DESC`
      )
        .bind(userId)
        .all<PasskeyRecord>();

      const passkeysList = (results || []).slice();

      // Auto-migration fallback: Check if user has a primary passkey registered in `users`
      // table that has not yet been populated in the `passkeys` table.
      const user = await env.DB.prepare('SELECT passkey_credential_id FROM users WHERE id = ?')
        .bind(userId)
        .first<{ passkey_credential_id: string | null }>();

      if (user?.passkey_credential_id) {
        const alreadyInList = passkeysList.some((p) => p.id === user.passkey_credential_id);
        if (!alreadyInList) {
          const revoked = await env.DB.prepare('SELECT id FROM passkeys WHERE id = ? AND is_revoked = 1')
            .bind(user.passkey_credential_id)
            .first();

          if (!revoked) {
            const resolvedDevice = parseDeviceName(request.headers.get('User-Agent'));
            const nowSec = Math.floor(Date.now() / 1000);
            const synthesized: PasskeyRecord = {
              id: user.passkey_credential_id,
              user_id: userId,
              name: 'Windows Hello / Dispositivo Principal',
              device_name: resolvedDevice,
              created_at: nowSec,
              last_used_at: nowSec,
              is_revoked: 0,
            };

            await env.DB.prepare(
              `INSERT OR IGNORE INTO passkeys (id, user_id, name, device_name, created_at, last_used_at, is_revoked)
               VALUES (?, ?, ?, ?, ?, ?, 0)`
            )
              .bind(
                synthesized.id,
                userId,
                synthesized.name,
                synthesized.device_name,
                synthesized.created_at,
                synthesized.last_used_at
              )
              .run();

            passkeysList.unshift(synthesized);
          }
        }
      }

      return jsonResponse({
        success: true,
        data: { passkeys: passkeysList },
        timestamp: Date.now(),
      });
    }

    // -----------------------------------------------------------------------
    // POST /api/passkeys: Enroll new passkey for user (idempotent upsert)
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/passkeys' || path === '/api/v1/passkeys')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: RegisterPasskeyRequestBody;
      try {
        body = (await request.json()) as RegisterPasskeyRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400);
      }

      const { credential_id, name, device_name, allow_reactivate } = body;
      if (!credential_id || !name) {
        return errorResponse('MISSING_REQUIRED_FIELDS', 'Los campos credential_id y name son obligatorios', 400, undefined, env);
      }

      // Prevent background mount sync from silently resurrecting a remotely revoked passkey
      if (!allow_reactivate) {
        const revokedPasskey = await env.DB.prepare(
          'SELECT id FROM passkeys WHERE id = ? AND is_revoked = 1'
        )
          .bind(credential_id)
          .first<{ id: string }>();
        if (revokedPasskey) {
          return errorResponse(
            'PASSKEY_REVOKED',
            'Esta passkey fue revocada remotamente y no puede reactivarse automáticamente.',
            403,
            undefined,
            env
          );
        }
      }

      const resolvedDeviceName = device_name || parseDeviceName(request.headers.get('User-Agent'));

      const existingRecord = await env.DB.prepare(
        'SELECT name FROM passkeys WHERE id = ? AND user_id = ? AND is_revoked = 0'
      )
        .bind(credential_id, userId)
        .first<{ name?: string }>();

      const finalName = existingRecord?.name ? existingRecord.name : name.trim();

      const batchStatements = [
        env.DB.prepare(
          `INSERT INTO passkeys (id, user_id, name, device_name, created_at, is_revoked)
           VALUES (?, ?, ?, ?, unixepoch(), 0)
           ON CONFLICT(id) DO UPDATE SET 
             is_revoked = 0, 
             name = CASE WHEN passkeys.name IS NOT NULL AND passkeys.name != '' THEN passkeys.name ELSE excluded.name END, 
             last_used_at = unixepoch()`
        ).bind(credential_id, userId, finalName, resolvedDeviceName),
        env.DB.prepare(
          'UPDATE users SET passkey_credential_id = ? WHERE id = ?'
        ).bind(credential_id, userId),
      ];

      if (!existingRecord) {
        batchStatements.push(
          env.DB.prepare(
            `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
             VALUES (?, 'PASSKEY_ADDED', ?, ?, ?, unixepoch())`
          ).bind(
            userId,
            resolvedDeviceName,
            getIpCountry(request) || null,
            JSON.stringify({ passkey_id: credential_id, name: finalName })
          )
        );
      }

      await env.DB.batch(batchStatements);

      if (!existingRecord) {
        triggerSecurityAlert(env, userId, {
          type: 'PASSKEY_ADDED',
          titleEs: 'Nueva passkey registrada',
          titleEn: 'New passkey registered',
          bodyEs: `Se registró la llave biométrica "${finalName}" en ${resolvedDeviceName}`,
          bodyEn: `Biometric passkey "${finalName}" registered on ${resolvedDeviceName}`,
          deviceName: resolvedDeviceName,
          ipCountry: getIpCountry(request) || undefined,
        });
      }

      return jsonResponse(

        {
          success: true,
          data: {
            passkey: {
              id: credential_id,
              user_id: userId,
              name: finalName,
              device_name: resolvedDeviceName,
              created_at: Math.floor(Date.now() / 1000),
            },
          },
          timestamp: Date.now(),
        },
        201
      );
    }

    // -----------------------------------------------------------------------
    // DELETE /api/passkeys/:id: Remote revocation of individual passkey
    // -----------------------------------------------------------------------
    const passkeyMatch = path.match(/^\/api(?:\/v1)?\/passkeys\/([^/]+)$/);
    if (request.method === 'DELETE' && passkeyMatch) {
      const targetPasskeyId = decodeURIComponent(passkeyMatch[1]);
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const existing = await env.DB.prepare(
        'SELECT name, device_name FROM passkeys WHERE id = ? AND user_id = ?'
      )
        .bind(targetPasskeyId, userId)
        .first<{ name?: string; device_name?: string }>();

      const resolvedDevice = existing?.device_name || parseDeviceName(request.headers.get('User-Agent'));

      await env.DB.batch([
        env.DB.prepare(
          'UPDATE passkeys SET is_revoked = 1 WHERE id = ? AND user_id = ?'
        ).bind(targetPasskeyId, userId),
        env.DB.prepare(
          'UPDATE users SET passkey_credential_id = NULL WHERE id = ? AND passkey_credential_id = ?'
        ).bind(userId, targetPasskeyId),
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, metadata, created_at)
           VALUES (?, 'PASSKEY_REVOKED', ?, ?, unixepoch())`
        ).bind(userId, resolvedDevice, JSON.stringify({ revoked_passkey_id: targetPasskeyId, name: existing?.name })),
      ]);

      return jsonResponse({
        success: true,
        data: { revoked_passkey_id: targetPasskeyId },
        timestamp: Date.now(),
      });
    }

    // -----------------------------------------------------------------------
    // PATCH /api/passkeys/:id: Rename passkey
    // -----------------------------------------------------------------------
    if ((request.method === 'PATCH' || request.method === 'PUT') && passkeyMatch) {
      const targetPasskeyId = decodeURIComponent(passkeyMatch[1]);
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: UpdatePasskeyRequestBody;
      try {
        body = (await request.json()) as UpdatePasskeyRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400);
      }

      const newPasskeyName = body.name?.trim();
      if (!newPasskeyName) {
        return errorResponse('MISSING_PASSKEY_NAME', 'El campo name es obligatorio', 400);
      }

      const existingPasskey = await env.DB.prepare(
        'SELECT id, name, device_name FROM passkeys WHERE id = ? AND user_id = ? AND is_revoked = 0'
      )
        .bind(targetPasskeyId, userId)
        .first<{ id: string; name: string; device_name?: string }>();

      if (!existingPasskey) {
        return errorResponse('PASSKEY_NOT_FOUND', 'La passkey especificada no existe o fue revocada', 404);
      }

      const previousName = existingPasskey.name;

      let callerDeviceName: string | undefined;
      const sessionToken = request.headers.get('X-Session-Token');
      if (sessionToken) {
        const tokenHash = await hashToken(sessionToken);
        const cur = await env.DB.prepare('SELECT device_name FROM sessions WHERE (token_hash = ? OR prev_token_hash = ?)')
          .bind(tokenHash, tokenHash)
          .first<{ device_name: string }>();
        if (cur?.device_name) callerDeviceName = cur.device_name;
      }

      const deviceName = callerDeviceName || existingPasskey.device_name || parseDeviceName(request.headers.get('User-Agent'));

      await env.DB.batch([
        env.DB.prepare(
          'UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?'
        ).bind(newPasskeyName, targetPasskeyId, userId),
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, metadata, created_at)
           VALUES (?, 'PASSKEY_RENAMED', ?, ?, unixepoch())`
        ).bind(
          userId,
          deviceName,
          JSON.stringify({
            passkey_id: targetPasskeyId,
            previous_name: previousName,
            new_name: newPasskeyName,
          })
        ),
      ]);

      return jsonResponse({
        success: true,
        data: {
          passkey_id: targetPasskeyId,
          name: newPasskeyName,
        },
        timestamp: Date.now(),
      });
    }

    // -----------------------------------------------------------------------
    // GET /api/audit: Retrieve security event audit logs
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/audit' || path === '/api/v1/audit')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const { results } = await env.DB.prepare(
        `SELECT id, user_id, event_type, device_name, ip_country, metadata, created_at
         FROM audit_logs 
         WHERE user_id = ? 
         ORDER BY created_at DESC 
         LIMIT 50`
      )
        .bind(userId)
        .all<AuditLogRecord>();

      return jsonResponse({
        success: true,
        data: { audit_logs: results || [] },
        timestamp: Date.now(),
      });
    }

    // -----------------------------------------------------------------------
    // GET /api/vault: Retrieve current encrypted vault blob
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/vault' || path === '/api/v1/vault')) {
      const userId = request.headers.get('X-User-Id') || url.searchParams.get('user_id');

      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      // FIX-04 (v1.3.1): Sliding session token rotation on sync
      const newSessionToken = await rotateSessionOnRequest(request, env, userId);

      const vault = await env.DB.prepare(
        'SELECT user_id, encrypted_blob, iv, version, updated_at FROM vaults WHERE user_id = ?'
      )
        .bind(userId)
        .first<{
          user_id: string;
          encrypted_blob: string;
          iv: string;
          version: number;
          updated_at: number;
        }>();

      if (!vault) {
        return errorResponse('VAULT_NOT_FOUND', 'Bóveda no encontrada para este usuario', 404, undefined, env);
      }

      // ETag and HTTP 304 Not Modified support
      const ifNoneMatch = request.headers.get('If-None-Match');
      const etag = `"v${vault.version}"`;

      if (ifNoneMatch === etag || ifNoneMatch === String(vault.version)) {
        const headers = new Headers({
          ...getSecurityHeaders(env),
          ETag: etag,
        });
        if (newSessionToken) {
          headers.set('X-New-Session-Token', newSessionToken);
        }
        return new Response(null, {
          status: 304,
          headers,
        });
      }

      const extraHeaders: Record<string, string> = { ETag: etag };
      if (newSessionToken) {
        extraHeaders['X-New-Session-Token'] = newSessionToken;
      }

      return jsonResponse(
        {
          success: true,
          data: {
            user_id: vault.user_id,
            encrypted_blob: vault.encrypted_blob,
            iv: vault.iv,
            version: vault.version,
            updated_at: vault.updated_at,
          },
          timestamp: Date.now(),
        },
        200,
        extraHeaders,
        env
      );
    }

    // -----------------------------------------------------------------------
    // PUT /api/vault: Update vault with optimistic concurrency control
    // -----------------------------------------------------------------------
    if (request.method === 'PUT' && (path === '/api/vault' || path === '/api/v1/vault')) {
      const userId = request.headers.get('X-User-Id');

      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      // Validate body & OCC version BEFORE rotating session token so 400/404/409 responses
      // never advance token_hash without returning X-New-Session-Token.
      let body: VaultUpdateRequestBody;
      try {
        body = (await request.json()) as VaultUpdateRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }

      const { encrypted_blob, iv, version } = body;

      if (!encrypted_blob || !iv || typeof version !== 'number') {
        return errorResponse(
          'MISSING_REQUIRED_FIELDS',
          'Los campos encrypted_blob, iv y version (numérico) son requeridos',
          400,
          undefined,
          env
        );
      }

      // Fetch current server vault state
      const current = await env.DB.prepare('SELECT encrypted_blob, iv, version FROM vaults WHERE user_id = ?')
        .bind(userId)
        .first<{ encrypted_blob: string; iv: string; version: number }>();

      if (!current) {
        return errorResponse('VAULT_NOT_FOUND', 'Bóveda no encontrada', 404, undefined, env);
      }

      // STRICT OPTIMISTIC CONCURRENCY CONTROL:
      // The incoming version MUST be exactly current.version + 1
      if (version !== current.version + 1) {
        return errorResponse(
          'VAULT_VERSION_CONFLICT',
          `Conflicto de sincronización: la versión enviada (${version}) no es consecutiva a la versión del servidor (${current.version}).`,
          409,
          {
            server_version: current.version,
            client_version: version,
          },
          env
        );
      }

      // FIX-04 (v1.3.1 / v2.6.1): Sliding session token rotation only after OCC validation succeeds
      const newSessionToken = await rotateSessionOnRequest(request, env, userId);
      const resolvedDeviceName = parseDeviceName(request.headers.get('User-Agent'));
      const ipCountry = getIpCountry(request) || null;

      // Update vault, archive snapshot (max 5 rotating), and append sync and audit logs
      await env.DB.batch([
        // 1. Archive previous state as snapshot for disaster recovery (Milestone v2.0)
        env.DB.prepare(
          `INSERT INTO vault_snapshots (user_id, encrypted_blob, iv, vault_version, created_at)
           VALUES (?, ?, ?, ?, unixepoch())`
        ).bind(userId, current.encrypted_blob, current.iv, current.version),
        // 2. Prune old snapshots: keep at most 5 latest snapshots per user
        env.DB.prepare(
          `DELETE FROM vault_snapshots 
           WHERE user_id = ? AND id NOT IN (
             SELECT id FROM vault_snapshots WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 5
           )`
        ).bind(userId, userId),
        // 3. Update active vault state
        env.DB.prepare(
          `UPDATE vaults 
           SET encrypted_blob = ?, iv = ?, version = ?, updated_at = unixepoch() 
           WHERE user_id = ? AND version = ?`
        ).bind(encrypted_blob, iv, version, userId, current.version),
        // 4. Sync log
        env.DB.prepare(
          `INSERT INTO sync_logs (user_id, action, client_version, server_version, created_at) 
           VALUES (?, 'SYNC_PUSH', ?, ?, unixepoch())`
        ).bind(userId, version, version),
        // 5. Audit log
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
           VALUES (?, 'VAULT_SYNC', ?, ?, ?, unixepoch())`
        ).bind(userId, resolvedDeviceName, ipCountry, JSON.stringify({ version })),
      ]);

      const extraHeaders: Record<string, string> = {};
      if (newSessionToken) {
        extraHeaders['X-New-Session-Token'] = newSessionToken;
      }

      return jsonResponse({
        success: true,
        data: {
          user_id: userId,
          version,
          updated_at: Math.floor(Date.now() / 1000),
        },
        timestamp: Date.now(),
      }, 200, extraHeaders, env);
    }

    // -----------------------------------------------------------------------
    // GET /api/vault/snapshots: Retrieve historical snapshots list for rollback (v2.0)
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/vault/snapshots' || path === '/api/v1/vault/snapshots')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const newSessionToken = await rotateSessionOnRequest(request, env, userId);

      const snapshots = await env.DB.prepare(
        `SELECT id, user_id, vault_version, created_at 
         FROM vault_snapshots 
         WHERE user_id = ? 
         ORDER BY created_at DESC, id DESC`
      ).bind(userId).all<VaultSnapshotRecord>();

      const extraHeaders: Record<string, string> = {};
      if (newSessionToken) {
        extraHeaders['X-New-Session-Token'] = newSessionToken;
      }

      return jsonResponse({
        success: true,
        data: snapshots.results || [],
        timestamp: Date.now(),
      }, 200, extraHeaders, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/vault/restore/:vault_version: Rollback vault to previous snapshot (v2.0)
    // -----------------------------------------------------------------------
    const restoreMatch = path.match(/^\/api(?:\/v1)?\/vault\/restore\/(\d+)$/);
    if (request.method === 'POST' && restoreMatch) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const targetVersion = parseInt(restoreMatch[1], 10);

      // Fetch snapshot to restore BEFORE rotating session token
      const snapshot = await env.DB.prepare(
        `SELECT encrypted_blob, iv, vault_version 
         FROM vault_snapshots 
         WHERE user_id = ? AND vault_version = ? 
         ORDER BY created_at DESC, id DESC LIMIT 1`
      ).bind(userId, targetVersion).first<{ encrypted_blob: string; iv: string; vault_version: number }>();

      if (!snapshot) {
        return errorResponse('SNAPSHOT_NOT_FOUND', `No se encontró ningún respaldo histórico de la versión ${targetVersion}`, 404, undefined, env);
      }

      // Fetch current vault state
      const current = await env.DB.prepare(
        'SELECT encrypted_blob, iv, version FROM vaults WHERE user_id = ?'
      ).bind(userId).first<{ encrypted_blob: string; iv: string; version: number }>();

      if (!current) {
        return errorResponse('VAULT_NOT_FOUND', 'Bóveda actual no encontrada', 404, undefined, env);
      }

      const newSessionToken = await rotateSessionOnRequest(request, env, userId);
      // Strictly increment version so OCC clients immediately sync the rollback
      const newVersion = current.version + 1;
      const resolvedDeviceName = parseDeviceName(request.headers.get('User-Agent'));
      const restoreIpCountry = getIpCountry(request) || null;

      await env.DB.batch([
        // 1. Archive current state as snapshot before restoring
        env.DB.prepare(
          `INSERT INTO vault_snapshots (user_id, encrypted_blob, iv, vault_version, created_at)
           VALUES (?, ?, ?, ?, unixepoch())`
        ).bind(userId, current.encrypted_blob, current.iv, current.version),
        // 2. Prune old snapshots (keep top 5)
        env.DB.prepare(
          `DELETE FROM vault_snapshots 
           WHERE user_id = ? AND id NOT IN (
             SELECT id FROM vault_snapshots WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 5
           )`
        ).bind(userId, userId),
        // 3. Promote snapshot content to current vault with bumped version
        env.DB.prepare(
          `UPDATE vaults 
           SET encrypted_blob = ?, iv = ?, version = ?, updated_at = unixepoch() 
           WHERE user_id = ?`
        ).bind(snapshot.encrypted_blob, snapshot.iv, newVersion, userId),
        // 4. Sync log
        env.DB.prepare(
          `INSERT INTO sync_logs (user_id, action, client_version, server_version, created_at) 
           VALUES (?, 'VAULT_RESTORE', ?, ?, unixepoch())`
        ).bind(userId, newVersion, newVersion),
        // 5. Audit log
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
           VALUES (?, 'VAULT_RESTORE_SNAPSHOT', ?, ?, ?, unixepoch())`
        ).bind(userId, resolvedDeviceName, restoreIpCountry, JSON.stringify({ restored_from_version: targetVersion, new_version: newVersion })),
      ]);

      const extraHeaders: Record<string, string> = {};
      if (newSessionToken) {
        extraHeaders['X-New-Session-Token'] = newSessionToken;
      }

      return jsonResponse({
        success: true,
        data: {
          user_id: userId,
          encrypted_blob: snapshot.encrypted_blob,
          iv: snapshot.iv,
          version: newVersion,
          restored_from_version: targetVersion,
          updated_at: Math.floor(Date.now() / 1000),
        },
        timestamp: Date.now(),
      }, 200, extraHeaders, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/auth/upgrade-kdf: Seamless promotion from PBKDF2 to Argon2id
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/auth/upgrade-kdf' || path === '/api/v1/auth/upgrade-kdf')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: UpgradeKdfRequestBody;
      try {
        body = (await request.json()) as UpgradeKdfRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }

      const { kdf_salt, kdf_algorithm, encrypted_blob, iv } = body;
      if (!kdf_salt || !kdf_algorithm || !encrypted_blob || !iv) {
        return errorResponse(
          'MISSING_REQUIRED_FIELDS',
          'Los campos kdf_salt, kdf_algorithm, encrypted_blob e iv son obligatorios',
          400,
          undefined,
          env
        );
      }

      const currentVault = await env.DB.prepare('SELECT version FROM vaults WHERE user_id = ?')
        .bind(userId)
        .first<{ version: number }>();

      if (!currentVault) {
        return errorResponse('VAULT_NOT_FOUND', 'Bóveda no encontrada', 404, undefined, env);
      }

      const newVersion = currentVault.version + 1;
      const resolvedDeviceName = parseDeviceName(request.headers.get('User-Agent'));
      const kdfIpCountry = getIpCountry(request) || null;
      const newVerifierHash = body.auth_key?.trim() ? await hashToken(body.auth_key.trim()) : null;
      const newWrappedEcdh = body.wrapped_ecdh_private_key?.trim() || null;

      const batchStatements = [
        env.DB.prepare(
          'UPDATE users SET kdf_salt = ?, kdf_algorithm = ?, updated_at = unixepoch() WHERE id = ?'
        ).bind(kdf_salt, kdf_algorithm, userId),
        env.DB.prepare(
          'UPDATE vaults SET encrypted_blob = ?, iv = ?, version = ?, updated_at = unixepoch() WHERE user_id = ?'
        ).bind(encrypted_blob, iv, newVersion, userId),
        // Purge pre-upgrade snapshots encrypted under the old Master Key so restoring them cannot brick the vault
        env.DB.prepare(
          'DELETE FROM vault_snapshots WHERE user_id = ?'
        ).bind(userId),
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
           VALUES (?, 'KDF_UPGRADED', ?, ?, ?, unixepoch())`
        ).bind(userId, resolvedDeviceName, kdfIpCountry, JSON.stringify({ algorithm: kdf_algorithm, version: newVersion })),
      ];

      if (Array.isArray(body.folders)) {
        for (const folder of body.folders) {
          if (folder?.id && folder?.encrypted_name) {
            batchStatements.push(
              env.DB.prepare(
                'UPDATE folders SET encrypted_name = ? WHERE id = ? AND user_id = ?'
              ).bind(folder.encrypted_name, folder.id, userId)
            );
          }
        }
      }

      if (newVerifierHash) {
        batchStatements.push(
          env.DB.prepare(
            'UPDATE users SET auth_verifier_hash = ? WHERE id = ?'
          ).bind(newVerifierHash, userId)
        );
      }

      if (newWrappedEcdh) {
        batchStatements.push(
          env.DB.prepare(
            'UPDATE users SET wrapped_ecdh_private_key = ? WHERE id = ?'
          ).bind(newWrappedEcdh, userId)
        );
      }

      await env.DB.batch(batchStatements);

      return jsonResponse({
        success: true,
        data: {
          user_id: userId,
          kdf_algorithm,
          version: newVersion,
          updated_at: Math.floor(Date.now() / 1000),
        },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // GET /api/notifications/vapid-public-key: Retrieve VAPID public key for Web Push
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/notifications/vapid-public-key' || path === '/api/v1/notifications/vapid-public-key')) {
      const vapidKeys = await getOrCreateVapidKeys(env);
      return jsonResponse({
        success: true,
        data: { public_key: vapidKeys.publicKey },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/notifications/push-subscribe: Register Web Push subscription
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/notifications/push-subscribe' || path === '/api/v1/notifications/push-subscribe')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: PushSubscriptionRequestBody;
      try {
        body = (await request.json()) as PushSubscriptionRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }

      const { endpoint, p256dh, auth } = body;
      if (!endpoint || !p256dh || !auth) {
        return errorResponse('MISSING_REQUIRED_FIELDS', 'endpoint, p256dh y auth son obligatorios', 400, undefined, env);
      }

      if (!isAllowedWebPushEndpoint(endpoint)) {
        return errorResponse(
          'INVALID_PUSH_ENDPOINT',
          'El endpoint Web Push no corresponde a un proveedor HTTPS autorizado.',
          400,
          undefined,
          env
        );
      }

      const existingSub = await env.DB.prepare(
        'SELECT user_id FROM push_subscriptions WHERE endpoint = ?'
      )
        .bind(endpoint)
        .first<{ user_id: string }>();

      if (existingSub && existingSub.user_id !== userId) {
        return errorResponse(
          'PUSH_ENDPOINT_CONFLICT',
          'Esta suscripción Web Push ya pertenece a otra cuenta.',
          403,
          undefined,
          env
        );
      }

      const userAgent = request.headers.get('User-Agent') || null;
      const subId = `sub_${crypto.randomUUID()}`;

      await env.DB.prepare(
        `INSERT INTO push_subscriptions (id, user_id, endpoint, p256dh, auth, user_agent, created_at)
         VALUES (?, ?, ?, ?, ?, ?, unixepoch())
         ON CONFLICT(endpoint) DO UPDATE SET 
           user_id = excluded.user_id,
           p256dh = excluded.p256dh,
           auth = excluded.auth,
           user_agent = excluded.user_agent`
      ).bind(subId, userId, endpoint, p256dh, auth, userAgent).run();

      return jsonResponse({
        success: true,
        data: { message: 'Suscripción push registrada exitosamente', subscribed: true },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/notifications/push-unsubscribe: Remove Web Push subscription
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/notifications/push-unsubscribe' || path === '/api/v1/notifications/push-unsubscribe')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: { endpoint?: string } = {};
      try {
        body = (await request.json()) as { endpoint?: string };
      } catch {
        // body optional
      }

      if (body.endpoint) {
        await env.DB.prepare('DELETE FROM push_subscriptions WHERE endpoint = ? AND user_id = ?')
          .bind(body.endpoint, userId)
          .run();
      } else {
        await env.DB.prepare('DELETE FROM push_subscriptions WHERE user_id = ?')
          .bind(userId)
          .run();
      }

      return jsonResponse({
        success: true,
        data: { message: 'Suscripción eliminada', unsubscribed: true },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/notifications/test-push: Dispatch immediate test push
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/notifications/test-push' || path === '/api/v1/notifications/test-push')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const subs = await env.DB.prepare('SELECT id, endpoint, p256dh, auth FROM push_subscriptions WHERE user_id = ?')
        .bind(userId)
        .all<{ id: string; endpoint: string; p256dh: string; auth: string }>();

      if (!subs.results || subs.results.length === 0) {
        return errorResponse('NO_PUSH_SUBSCRIPTION', 'No hay suscripciones Web Push activas en este dispositivo', 400, undefined, env);
      }

      let sentCount = 0;
      for (const sub of subs.results) {
        const res = await sendWebPushNotification(env, sub, {
          title: '🛡️ Revolt Pass: Alerta de Prueba',
          body: 'Las notificaciones push nativas están activas y funcionando correctamente.',
          eventType: 'TEST_PUSH',
          timestamp: Date.now(),
        });
        if (res.success) sentCount++;
        if (res.expired) {
          await env.DB.prepare('DELETE FROM push_subscriptions WHERE id = ?').bind(sub.id).run();
        }
      }

      return jsonResponse({
        success: true,
        data: { sent_count: sentCount },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // GET /api/notifications/settings: Retrieve user notification preferences
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/notifications/settings' || path === '/api/v1/notifications/settings')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const settings = await env.DB.prepare(
        'SELECT * FROM user_notification_settings WHERE user_id = ?'
      )
        .bind(userId)
        .first<UserNotificationSettingsRecord>();

      return jsonResponse({
        success: true,
        data: {
          push_enabled: settings ? settings.push_enabled === 1 : true,
          email_enabled: settings ? settings.email_enabled === 1 : false,
          email_provider: settings?.email_provider || 'resend',
          has_resend_api_key: !!(settings?.resend_api_key),
          resend_from_email: settings?.resend_from_email || '',
          destination_email: settings?.destination_email || '',
          notify_new_country: settings ? settings.notify_new_country === 1 : true,
          notify_new_session: settings ? settings.notify_new_session === 1 : true,
          notify_passkey_added: settings ? settings.notify_passkey_added === 1 : true,
          notify_session_revoked: settings ? settings.notify_session_revoked === 1 : true,
        },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/notifications/settings: Save user notification preferences
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/notifications/settings' || path === '/api/v1/notifications/settings')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: UpdateNotificationSettingsRequestBody;
      try {
        body = (await request.json()) as UpdateNotificationSettingsRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }

      const existing = await env.DB.prepare(
        'SELECT * FROM user_notification_settings WHERE user_id = ?'
      )
        .bind(userId)
        .first<UserNotificationSettingsRecord>();

      const pushEnabled = body.push_enabled !== undefined ? (body.push_enabled ? 1 : 0) : (existing?.push_enabled ?? 1);
      const emailEnabled = body.email_enabled !== undefined ? (body.email_enabled ? 1 : 0) : (existing?.email_enabled ?? 0);
      const emailProvider = body.email_provider || existing?.email_provider || 'resend';
      const clearResendKey = body.clear_resend_api_key === true;
      const resendApiKey = clearResendKey
        ? null
        : body.resend_api_key !== undefined
        ? body.resend_api_key
        : existing?.resend_api_key;
      const resendFromEmail = body.resend_from_email !== undefined ? body.resend_from_email : existing?.resend_from_email;
      const destinationEmail = body.destination_email !== undefined ? body.destination_email : existing?.destination_email;
      const notifyNewCountry = body.notify_new_country !== undefined ? (body.notify_new_country ? 1 : 0) : (existing?.notify_new_country ?? 1);
      const notifyNewSession = body.notify_new_session !== undefined ? (body.notify_new_session ? 1 : 0) : (existing?.notify_new_session ?? 1);
      const notifyPasskeyAdded = body.notify_passkey_added !== undefined ? (body.notify_passkey_added ? 1 : 0) : (existing?.notify_passkey_added ?? 1);
      const notifySessionRevoked = body.notify_session_revoked !== undefined ? (body.notify_session_revoked ? 1 : 0) : (existing?.notify_session_revoked ?? 1);

      await env.DB.prepare(
        `INSERT INTO user_notification_settings (
           user_id, push_enabled, email_enabled, email_provider,
           resend_api_key, resend_from_email, destination_email,
           notify_new_country, notify_new_session, notify_passkey_added, notify_session_revoked,
           updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, unixepoch())
         ON CONFLICT(user_id) DO UPDATE SET
           push_enabled = excluded.push_enabled,
           email_enabled = excluded.email_enabled,
           email_provider = excluded.email_provider,
           resend_api_key = ${clearResendKey ? 'NULL' : "CASE WHEN excluded.resend_api_key IS NOT NULL AND excluded.resend_api_key != '' THEN excluded.resend_api_key ELSE user_notification_settings.resend_api_key END"},
           resend_from_email = excluded.resend_from_email,
           destination_email = excluded.destination_email,
           notify_new_country = excluded.notify_new_country,
           notify_new_session = excluded.notify_new_session,
           notify_passkey_added = excluded.notify_passkey_added,
           notify_session_revoked = excluded.notify_session_revoked,
           updated_at = unixepoch()`
      ).bind(
        userId, pushEnabled, emailEnabled, emailProvider,
        resendApiKey || null, resendFromEmail || null, destinationEmail || null,
        notifyNewCountry, notifyNewSession, notifyPasskeyAdded, notifySessionRevoked
      ).run();

      return jsonResponse({
        success: true,
        data: { message: 'Preferencias de notificación guardadas' },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/notifications/test-email: Test BYOK email alert
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/notifications/test-email' || path === '/api/v1/notifications/test-email')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: TestEmailRequestBody;
      try {
        body = (await request.json()) as TestEmailRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }

      const { provider = 'resend', resend_api_key, resend_from_email, destination_email } = body;
      if (!destination_email || !destination_email.includes('@')) {
        return errorResponse('INVALID_EMAIL', 'Debe especificar un email de destino válido', 400, undefined, env);
      }

      let finalApiKey = resend_api_key;
      if (provider === 'resend' && !finalApiKey) {
        const stored = await env.DB.prepare('SELECT resend_api_key FROM user_notification_settings WHERE user_id = ?')
          .bind(userId)
          .first<{ resend_api_key?: string }>();
        finalApiKey = stored?.resend_api_key;
      }

      if (provider === 'resend' && !finalApiKey) {
        return errorResponse('MISSING_API_KEY', 'Se requiere una API Key de Resend para realizar la prueba', 400, undefined, env);
      }

      const result = await dispatchEmailAlert(env, {
        to: destination_email,
        provider,
        resendApiKey: finalApiKey,
        resendFromEmail: resend_from_email,
        title: '🛡️ Revolt Pass: Correo de Prueba de Seguridad',
        eventType: 'Prueba de Alertas Proactivas',
        deviceName: parseDeviceName(request.headers.get('User-Agent')),
        ipCountry: getIpCountry(request) || 'AR',
        timestamp: Date.now(),
      });

      if (!result.success) {
        return errorResponse('EMAIL_SEND_FAILED', result.error || 'Falló el envío de correo', 502, undefined, env);
      }

      return jsonResponse({
        success: true,
        data: { message: 'Correo de prueba enviado exitosamente' },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // GET /api/users/me/ecdh-key: Retrieve own ECDH public key & wrapped private key (v2.5.1)
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/users/me/ecdh-key' || path === '/api/v1/users/me/ecdh-key')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const userRow = await env.DB.prepare(
        'SELECT id, ecdh_public_key, wrapped_ecdh_private_key FROM users WHERE id = ?'
      )
        .bind(userId)
        .first<{ id: string; ecdh_public_key: string | null; wrapped_ecdh_private_key: string | null }>();

      if (!userRow) {
        return errorResponse('USER_NOT_FOUND', 'Usuario no encontrado', 404, undefined, env);
      }

      return jsonResponse({
        success: true,
        data: {
          user_id: userRow.id,
          ecdh_public_key: userRow.ecdh_public_key ?? null,
          wrapped_ecdh_private_key: userRow.wrapped_ecdh_private_key ?? null,
        },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/users/me/ecdh-key: Register or update own ECDH P-384 public key & wrapped private key (v2.5 / ADR-014)
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/users/me/ecdh-key' || path === '/api/v1/users/me/ecdh-key')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: RegisterEcdhKeyRequestBody;
      try {
        body = (await request.json()) as RegisterEcdhKeyRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }

      const ecdhPublicKey = body.ecdh_public_key?.trim();
      if (!ecdhPublicKey) {
        return errorResponse('MISSING_ECDH_PUBLIC_KEY', 'El campo ecdh_public_key es obligatorio', 400, undefined, env);
      }

      const wrappedEcdhPrivateKey = body.wrapped_ecdh_private_key?.trim() || null;
      const resolvedDeviceName = parseDeviceName(request.headers.get('User-Agent'));

      const batchStatements = [
        env.DB.prepare(
          'UPDATE users SET ecdh_public_key = ?, updated_at = unixepoch() WHERE id = ?'
        ).bind(ecdhPublicKey, userId),
        env.DB.prepare(
          `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
           VALUES (?, 'ECDH_KEY_REGISTERED', ?, ?, ?, unixepoch())`
        ).bind(
          userId,
          resolvedDeviceName,
          getIpCountry(request) || null,
          JSON.stringify({ key_length: ecdhPublicKey.length, has_wrapped_private: Boolean(wrappedEcdhPrivateKey) })
        ),
      ];

      if (wrappedEcdhPrivateKey) {
        batchStatements.push(
          env.DB.prepare(
            'UPDATE users SET wrapped_ecdh_private_key = ? WHERE id = ?'
          ).bind(wrappedEcdhPrivateKey, userId)
        );
      }

      await env.DB.batch(batchStatements);

      return jsonResponse({
        success: true,
        data: {
          user_id: userId,
          ecdh_public_key: ecdhPublicKey,
          wrapped_ecdh_private_key: wrappedEcdhPrivateKey,
        },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // GET /api/users/:username/public-key: Retrieve recipient ECDH public key (v2.5 / ADR-014)
    // Requires active session token and rate limiting (VEC-NEW-03 mitigation)
    // -----------------------------------------------------------------------
    const pubKeyMatch = path.match(/^\/api(?:\/v1)?\/users\/([^/]+)\/public-key$/);
    if (request.method === 'GET' && pubKeyMatch) {
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const rateLimitError = await applyRateLimit(`pubkey:${ip}`, env);
      if (rateLimitError) return rateLimitError;

      const userId = request.headers.get('X-User-Id');
      const sessionToken = request.headers.get('X-Session-Token');
      if (!userId || !sessionToken) {
        return errorResponse('UNAUTHORIZED', 'Autenticación de sesión requerida para consultar claves públicas', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const targetUsername = decodeURIComponent(pubKeyMatch[1]).trim().toLowerCase();
      if (!targetUsername) {
        return errorResponse('MISSING_USERNAME', 'Nombre de usuario requerido', 400, undefined, env);
      }

      const targetUser = await env.DB.prepare(
        'SELECT id, username, ecdh_public_key FROM users WHERE username = ? COLLATE NOCASE'
      )
        .bind(targetUsername)
        .first<{ id: string; username: string; ecdh_public_key: string | null }>();

      if (!targetUser) {
        return errorResponse('USER_NOT_FOUND', `Usuario "${targetUsername}" no encontrado`, 404, undefined, env);
      }

      if (!targetUser.ecdh_public_key) {
        return errorResponse(
          'ECDH_PUBLIC_KEY_NOT_FOUND',
          `El usuario "@${targetUser.username}" aún no tiene una clave pública ECDH configurada`,
          404,
          undefined,
          env
        );
      }

      return jsonResponse({
        success: true,
        data: {
          user_id: targetUser.id,
          username: targetUser.username,
          ecdh_public_key: targetUser.ecdh_public_key,
        },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // POST /api/shared-items: Share an item with another user (v2.5 / ADR-014)
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/shared-items' || path === '/api/v1/shared-items')) {
      const userId = request.headers.get('X-User-Id');
      const sessionToken = request.headers.get('X-Session-Token');
      if (!userId || !sessionToken) {
        return errorResponse('UNAUTHORIZED', 'Cabeceras X-User-Id y X-Session-Token requeridas', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: CreateSharedItemRequestBody;
      try {
        body = (await request.json()) as CreateSharedItemRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }

      const {
        recipient_username,
        source_item_id,
        encrypted_item,
        item_iv,
        encrypted_item_key,
        key_iv,
        permissions = 'read',
      } = body;

      if (
        !recipient_username ||
        !source_item_id ||
        !encrypted_item ||
        !item_iv ||
        !encrypted_item_key ||
        !key_iv
      ) {
        return errorResponse(
          'MISSING_REQUIRED_FIELDS',
          'Todos los campos del paquete cifrado son obligatorios',
          400,
          undefined,
          env
        );
      }

      if (permissions !== 'read' && permissions !== 'write') {
        return errorResponse('INVALID_PERMISSIONS', 'El campo permissions debe ser "read" o "write"', 400, undefined, env);
      }

      const cleanRecipient = recipient_username.trim().toLowerCase();
      const recipientUser = await env.DB.prepare(
        'SELECT id, username FROM users WHERE username = ? COLLATE NOCASE'
      )
        .bind(cleanRecipient)
        .first<{ id: string; username: string }>();

      if (!recipientUser) {
        return errorResponse('RECIPIENT_NOT_FOUND', `El destinatario "${cleanRecipient}" no existe`, 404, undefined, env);
      }

      if (recipientUser.id === userId) {
        return errorResponse('CANNOT_SHARE_WITH_SELF', 'No puedes compartir un ítem contigo mismo', 400, undefined, env);
      }

      const ownerUser = await env.DB.prepare('SELECT id, username FROM users WHERE id = ?')
        .bind(userId)
        .first<{ id: string; username: string }>();

      // Check if an active or previously revoked share already exists for (owner, recipient, source_item_id)
      const existingShare = await env.DB.prepare(
        `SELECT id, version, revoked_at FROM shared_items
         WHERE owner_user_id = ? AND recipient_user_id = ? AND source_item_id = ?`
      )
        .bind(userId, recipientUser.id, source_item_id)
        .first<{ id: string; version: number; revoked_at: number | null }>();

      const resolvedDeviceName = parseDeviceName(request.headers.get('User-Agent'));
      const ipCountry = getIpCountry(request) || null;
      const nowEpoch = Math.floor(Date.now() / 1000);

      if (existingShare && existingShare.revoked_at === null) {
        return errorResponse(
          'SHARED_ITEM_ALREADY_EXISTS',
          `Este ítem ya se encuentra compartido activamente con @${recipientUser.username}`,
          409,
          undefined,
          env
        );
      }

      let sharedItemId: string;
      let newVersion = 1;

      if (existingShare && existingShare.revoked_at !== null) {
        sharedItemId = existingShare.id;
        newVersion = existingShare.version + 1;
        await env.DB.batch([
          env.DB.prepare(
            `UPDATE shared_items
             SET encrypted_item = ?, item_iv = ?, encrypted_item_key = ?, key_iv = ?,
                 permissions = ?, version = ?, updated_at = unixepoch(), revoked_at = NULL
             WHERE id = ?`
          ).bind(
            encrypted_item,
            item_iv,
            encrypted_item_key,
            key_iv,
            permissions,
            newVersion,
            sharedItemId
          ),
          env.DB.prepare(
            `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
             VALUES (?, 'SHARED_ITEM_CREATED', ?, ?, ?, unixepoch())`
          ).bind(
            userId,
            resolvedDeviceName,
            ipCountry,
            JSON.stringify({
              shared_item_id: sharedItemId,
              recipient_username: recipientUser.username,
              source_item_id,
              permissions,
            })
          ),
          env.DB.prepare(
            `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
             VALUES (?, 'SHARED_ITEM_RECEIVED', ?, ?, ?, unixepoch())`
          ).bind(
            recipientUser.id,
            resolvedDeviceName,
            ipCountry,
            JSON.stringify({
              shared_item_id: sharedItemId,
              owner_username: ownerUser?.username || userId,
              permissions,
            })
          ),
        ]);
      } else {
        sharedItemId = `shi_${crypto.randomUUID()}`;
        await env.DB.batch([
          env.DB.prepare(
            `INSERT INTO shared_items (
               id, owner_user_id, recipient_user_id, source_item_id,
               encrypted_item, item_iv, encrypted_item_key, key_iv,
               permissions, version, created_at, updated_at, revoked_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, unixepoch(), unixepoch(), NULL)`
          ).bind(
            sharedItemId,
            userId,
            recipientUser.id,
            source_item_id,
            encrypted_item,
            item_iv,
            encrypted_item_key,
            key_iv,
            permissions
          ),
          env.DB.prepare(
            `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
             VALUES (?, 'SHARED_ITEM_CREATED', ?, ?, ?, unixepoch())`
          ).bind(
            userId,
            resolvedDeviceName,
            ipCountry,
            JSON.stringify({
              shared_item_id: sharedItemId,
              recipient_username: recipientUser.username,
              source_item_id,
              permissions,
            })
          ),
          env.DB.prepare(
            `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
             VALUES (?, 'SHARED_ITEM_RECEIVED', ?, ?, ?, unixepoch())`
          ).bind(
            recipientUser.id,
            resolvedDeviceName,
            ipCountry,
            JSON.stringify({
              shared_item_id: sharedItemId,
              owner_username: ownerUser?.username || userId,
              permissions,
            })
          ),
        ]);
      }

      return jsonResponse({
        success: true,
        data: {
          shared_item_id: sharedItemId,
          recipient_username: recipientUser.username,
          permissions,
          version: newVersion,
          created_at: nowEpoch,
        },
        timestamp: Date.now(),
      }, 201, {}, env);
    }

    // -----------------------------------------------------------------------
    // GET /api/shared-items: List active shared items received by current user (v2.5)
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/shared-items' || path === '/api/v1/shared-items')) {
      const userId = request.headers.get('X-User-Id');
      const sessionToken = request.headers.get('X-Session-Token');
      if (!userId || !sessionToken) {
        return errorResponse('UNAUTHORIZED', 'Cabeceras X-User-Id y X-Session-Token requeridas', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const { results } = await env.DB.prepare(
        `SELECT s.id, s.owner_user_id, s.recipient_user_id, s.source_item_id,
                s.encrypted_item, s.item_iv, s.encrypted_item_key, s.key_iv,
                s.permissions, s.version, s.created_at, s.updated_at, s.revoked_at,
                u.username AS owner_username, u.ecdh_public_key AS owner_ecdh_public_key
         FROM shared_items s
         JOIN users u ON u.id = s.owner_user_id
         WHERE s.recipient_user_id = ? AND s.revoked_at IS NULL
         ORDER BY s.created_at DESC`
      )
        .bind(userId)
        .all<SharedItemDbRecord & { owner_username: string; owner_ecdh_public_key?: string }>();

      return jsonResponse({
        success: true,
        data: {
          received: (results || []).map((r) => ({
            id: r.id,
            owner_username: r.owner_username,
            owner_ecdh_public_key: r.owner_ecdh_public_key || undefined,
            source_item_id: r.source_item_id,
            encrypted_item: r.encrypted_item,
            item_iv: r.item_iv,
            encrypted_item_key: r.encrypted_item_key,
            key_iv: r.key_iv,
            permissions: r.permissions,
            version: r.version,
            created_at: r.created_at,
            updated_at: r.updated_at,
          })),
        },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // GET /api/shared-items/sent: List active shared items sent by current user (v2.5)
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/shared-items/sent' || path === '/api/v1/shared-items/sent')) {
      const userId = request.headers.get('X-User-Id');
      const sessionToken = request.headers.get('X-Session-Token');
      if (!userId || !sessionToken) {
        return errorResponse('UNAUTHORIZED', 'Cabeceras X-User-Id y X-Session-Token requeridas', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const { results } = await env.DB.prepare(
        `SELECT s.id, s.owner_user_id, s.recipient_user_id, s.source_item_id,
                s.encrypted_item, s.item_iv, s.encrypted_item_key, s.key_iv,
                s.permissions, s.version, s.created_at, s.updated_at, s.revoked_at,
                u.username AS recipient_username, u.ecdh_public_key AS recipient_ecdh_public_key
         FROM shared_items s
         JOIN users u ON u.id = s.recipient_user_id
         WHERE s.owner_user_id = ? AND s.revoked_at IS NULL
         ORDER BY s.created_at DESC`
      )
        .bind(userId)
        .all<SharedItemDbRecord & { recipient_username: string; recipient_ecdh_public_key?: string }>();

      return jsonResponse({
        success: true,
        data: {
          sent: (results || []).map((r) => ({
            id: r.id,
            recipient_username: r.recipient_username,
            recipient_ecdh_public_key: r.recipient_ecdh_public_key || undefined,
            source_item_id: r.source_item_id,
            encrypted_item: r.encrypted_item,
            item_iv: r.item_iv,
            encrypted_item_key: r.encrypted_item_key,
            key_iv: r.key_iv,
            permissions: r.permissions,
            version: r.version,
            created_at: r.created_at,
            updated_at: r.updated_at,
          })),
        },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // PUT / DELETE /api/shared-items/:id: Update or revoke/reject a shared item (v2.5)
    // -----------------------------------------------------------------------
    const sharedItemMatch = path.match(/^\/api(?:\/v1)?\/shared-items\/([^/]+)$/);
    if (sharedItemMatch && sharedItemMatch[1] !== 'sent') {
      const sharedItemId = decodeURIComponent(sharedItemMatch[1]);
      const userId = request.headers.get('X-User-Id');
      const sessionToken = request.headers.get('X-Session-Token');
      if (!userId || !sessionToken) {
        return errorResponse('UNAUTHORIZED', 'Cabeceras X-User-Id y X-Session-Token requeridas', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const existing = await env.DB.prepare(
        `SELECT id, owner_user_id, recipient_user_id, source_item_id,
                encrypted_item, item_iv, encrypted_item_key, key_iv,
                permissions, version, created_at, updated_at, revoked_at
         FROM shared_items WHERE id = ? AND revoked_at IS NULL`
      )
        .bind(sharedItemId)
        .first<SharedItemDbRecord>();

      if (!existing) {
        return errorResponse('SHARED_ITEM_NOT_FOUND', 'El ítem compartido no existe o ya fue revocado', 404, undefined, env);
      }

      const resolvedDeviceName = parseDeviceName(request.headers.get('User-Agent'));
      const ipCountry = getIpCountry(request) || null;

      if (request.method === 'PUT') {
        const isOwner = existing.owner_user_id === userId;
        const isWritableRecipient = existing.recipient_user_id === userId && existing.permissions === 'write';
        if (!isOwner && !isWritableRecipient) {
          return errorResponse(
            'FORBIDDEN',
            'No tienes permisos de escritura sobre este ítem compartido',
            403,
            undefined,
            env
          );
        }

        let body: UpdateSharedItemRequestBody;
        try {
          body = (await request.json()) as UpdateSharedItemRequestBody;
        } catch {
          return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
        }

        const isPermissionOnlyOwnerUpdate =
          isOwner &&
          !body.encrypted_item &&
          !body.item_iv &&
          (body.permissions === 'read' || body.permissions === 'write');

        if (!isPermissionOnlyOwnerUpdate && (!body.encrypted_item || !body.item_iv)) {
          return errorResponse('MISSING_REQUIRED_FIELDS', 'encrypted_item e item_iv son obligatorios', 400, undefined, env);
        }

        const nextEncryptedItem = body.encrypted_item || existing.encrypted_item;
        const nextItemIv = body.item_iv || existing.item_iv;
        const nextEncryptedKey = body.encrypted_item_key || existing.encrypted_item_key;
        const nextKeyIv = body.key_iv || existing.key_iv;
        const nextPermissions = isOwner && (body.permissions === 'read' || body.permissions === 'write')
          ? body.permissions
          : existing.permissions;
        const nextVersion = existing.version + 1;

        await env.DB.batch([
          env.DB.prepare(
            `UPDATE shared_items
             SET encrypted_item = ?, item_iv = ?, encrypted_item_key = ?, key_iv = ?,
                 permissions = ?, version = ?, updated_at = unixepoch()
             WHERE id = ?`
          ).bind(
            nextEncryptedItem,
            nextItemIv,
            nextEncryptedKey,
            nextKeyIv,
            nextPermissions,
            nextVersion,
            sharedItemId
          ),
          env.DB.prepare(
            `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
             VALUES (?, 'SHARED_ITEM_UPDATED', ?, ?, ?, unixepoch())`
          ).bind(
            userId,
            resolvedDeviceName,
            ipCountry,
            JSON.stringify({ shared_item_id: sharedItemId, version: nextVersion })
          ),
        ]);

        return jsonResponse({
          success: true,
          data: {
            shared_item_id: sharedItemId,
            version: nextVersion,
            permissions: nextPermissions,
          },
          timestamp: Date.now(),
        }, 200, {}, env);
      }

      if (request.method === 'DELETE') {
        const actionParam = url.searchParams.get('action');
        const isOwner = existing.owner_user_id === userId;
        const isRecipientRejecting = actionParam === 'reject' && existing.recipient_user_id === userId;

        if (!isOwner && !isRecipientRejecting) {
          return errorResponse(
            'FORBIDDEN',
            'Solo el propietario del ítem puede revocar el acceso compartido',
            403,
            undefined,
            env
          );
        }

        const eventType = isOwner ? 'SHARED_ITEM_REVOKED' : 'SHARED_ITEM_REJECTED';

        await env.DB.batch([
          env.DB.prepare(
            'UPDATE shared_items SET revoked_at = unixepoch(), updated_at = unixepoch() WHERE id = ?'
          ).bind(sharedItemId),
          env.DB.prepare(
            `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
             VALUES (?, ?, ?, ?, ?, unixepoch())`
          ).bind(
             existing.owner_user_id,
            eventType,
            resolvedDeviceName,
            ipCountry,
            JSON.stringify({
              shared_item_id: sharedItemId,
              source_item_id: existing.source_item_id,
              by_user_id: userId,
            })
          ),
          env.DB.prepare(
            `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
             VALUES (?, ?, ?, ?, ?, unixepoch())`
          ).bind(
            existing.recipient_user_id,
            eventType,
            resolvedDeviceName,
            ipCountry,
            JSON.stringify({
              shared_item_id: sharedItemId,
              source_item_id: existing.source_item_id,
              by_user_id: userId,
            })
          ),
        ]);

        return jsonResponse({
          success: true,
          data: {
            revoked_shared_item_id: sharedItemId,
            action: isOwner ? 'revoked' : 'rejected',
          },
          timestamp: Date.now(),
        }, 200, {}, env);
      }
    }

    // -----------------------------------------------------------------------
    // POST /api/security/duress-alert: Silent coercion alert (v2.4 / v2.5.1)
    // Logs an innocuous SESSION_VERIFICATION audit entry to avoid tipping off
    // an inspecting adversary, while dispatching proactive alerts to user's channels.
    // -----------------------------------------------------------------------
    if (request.method === 'POST' && (path === '/api/security/duress-alert' || path === '/api/v1/security/duress-alert')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let duressBody: { reason?: string; webhook_url?: string } = {};
      try {
        duressBody = (await request.json()) as { reason?: string; webhook_url?: string };
      } catch {
        // Optional body
      }

      const resolvedDeviceName = parseDeviceName(request.headers.get('User-Agent'));
      const ipCountry = getIpCountry(request) || null;

      await env.DB.prepare(
        `INSERT INTO audit_logs (user_id, event_type, device_name, ip_country, metadata, created_at)
         VALUES (?, 'SESSION_VERIFICATION', ?, ?, ?, unixepoch())`
      )
        .bind(userId, resolvedDeviceName, ipCountry, JSON.stringify({ status: 'ok' }))
        .run();

      await triggerSecurityAlert(env, userId, {
        type: 'DURESS_ALERT',
        titleEs: 'Alerta silenciosa de coacción activada',
        titleEn: 'Silent duress alert triggered',
        bodyEs: `Se desbloqueó la bóveda señuelo en ${resolvedDeviceName}${ipCountry ? ` (${ipCountry})` : ''}.`,
        bodyEn: `Decoy vault unlocked on ${resolvedDeviceName}${ipCountry ? ` (${ipCountry})` : ''}.`,
        deviceName: resolvedDeviceName,
        ipCountry: ipCountry || undefined,
      });

      // Server-side emergency webhook dispatch (bypasses browser connect-src CSP safely with SSRF guard)
      if (duressBody.webhook_url && isSafeExternalHttpsUrl(duressBody.webhook_url)) {
        try {
          await fetch(duressBody.webhook_url, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'User-Agent': 'RevoltPass-SecurityAlert/2.6.1',
            },
            body: JSON.stringify({
              event: 'SECURITY_HEARTBEAT_CHECK',
              device: resolvedDeviceName,
              country: ipCountry || undefined,
              timestamp: new Date().toISOString(),
            }),
          });
        } catch {
          // Never reveal or fail duress unlock on webhook network error
        }
      }

      return jsonResponse({
        success: true,
        data: { status: 'verified' },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // GET / PUT /api/vault/duress: Constant-size 16,400-byte Duress/Chaff envelope in D1 (v2.5.1)
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/vault/duress' || path === '/api/v1/vault/duress')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const userRow = await env.DB.prepare(
        'SELECT duress_envelope FROM users WHERE id = ?'
      )
        .bind(userId)
        .first<{ duress_envelope: string | null }>();

      let parsedEnvelope: UpsertDuressEnvelopeRequestBody | null = null;
      if (userRow?.duress_envelope) {
        try {
          parsedEnvelope = JSON.parse(userRow.duress_envelope) as UpsertDuressEnvelopeRequestBody;
        } catch {
          parsedEnvelope = null;
        }
      }

      return jsonResponse({
        success: true,
        data: { duress_envelope: parsedEnvelope },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    if (request.method === 'PUT' && (path === '/api/vault/duress' || path === '/api/v1/vault/duress')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: UpsertDuressEnvelopeRequestBody;
      try {
        body = (await request.json()) as UpsertDuressEnvelopeRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }

      if (!body.encrypted_blob || !body.iv || !body.kdf_salt) {
        return errorResponse('MISSING_REQUIRED_FIELDS', 'encrypted_blob, iv y kdf_salt son obligatorios', 400, undefined, env);
      }

      const blobLen = getBase64ByteLength(body.encrypted_blob);
      const ivLen = getBase64ByteLength(body.iv);
      const saltLen = getBase64ByteLength(body.kdf_salt);

      if (blobLen !== 16400 || ivLen !== 12 || saltLen !== 16) {
        return errorResponse(
          'INVALID_DURESS_ENVELOPE_SIZE',
          'El sobre señuelo debe medir exactamente 16,400 bytes con IV de 12 bytes y salt de 16 bytes.',
          400,
          { blobLen, ivLen, saltLen },
          env
        );
      }

      if (body.kdf_algorithm !== 'pbkdf2' && body.kdf_algorithm !== 'argon2id') {
        return errorResponse('INVALID_KDF_ALGORITHM', 'kdf_algorithm inválido', 400, undefined, env);
      }

      const serialized = JSON.stringify({
        encrypted_blob: body.encrypted_blob,
        iv: body.iv,
        kdf_salt: body.kdf_salt,
        kdf_algorithm: body.kdf_algorithm,
        kdf_iterations: Number(body.kdf_iterations) || (body.kdf_algorithm === 'argon2id' ? 3 : 600000),
      });

      await env.DB.prepare(
        'UPDATE users SET duress_envelope = ?, updated_at = unixepoch() WHERE id = ?'
      )
        .bind(serialized, userId)
        .run();

      return jsonResponse({
        success: true,
        data: { stored: true, size_bytes: blobLen },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // -----------------------------------------------------------------------
    // GET / POST / DELETE /api/folders: Zero-Knowledge Encrypted Folders CRUD (v2.5.1)
    // -----------------------------------------------------------------------
    if (request.method === 'GET' && (path === '/api/folders' || path === '/api/v1/folders')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      const { results } = await env.DB.prepare(
        'SELECT id, user_id, encrypted_name, created_at FROM folders WHERE user_id = ? ORDER BY created_at ASC'
      )
        .bind(userId)
        .all<FolderRecord>();

      return jsonResponse({
        success: true,
        data: { folders: results || [] },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    if (request.method === 'POST' && (path === '/api/folders' || path === '/api/v1/folders')) {
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      let body: CreateFolderRequestBody;
      try {
        body = (await request.json()) as CreateFolderRequestBody;
      } catch {
        return errorResponse('INVALID_JSON_BODY', 'El cuerpo de la solicitud no es un JSON válido', 400, undefined, env);
      }

      const encryptedName = body.encrypted_name?.trim();
      if (!encryptedName) {
        return errorResponse('MISSING_REQUIRED_FIELDS', 'El campo encrypted_name es obligatorio', 400, undefined, env);
      }

      const folderId = body.id?.trim() || `fld_${crypto.randomUUID()}`;
      const createdAt = Math.floor(Date.now() / 1000);

      await env.DB.prepare(
        `INSERT INTO folders (id, user_id, encrypted_name, created_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET encrypted_name = excluded.encrypted_name WHERE folders.user_id = excluded.user_id`
      )
        .bind(folderId, userId, encryptedName, createdAt)
        .run();

      return jsonResponse({
        success: true,
        data: {
          folder: {
            id: folderId,
            user_id: userId,
            encrypted_name: encryptedName,
            created_at: createdAt,
          },
        },
        timestamp: Date.now(),
      }, 201, {}, env);
    }

    const folderMatch = path.match(/^\/api(?:\/v1)?\/folders\/([^/]+)$/);
    if (request.method === 'DELETE' && folderMatch) {
      const folderId = decodeURIComponent(folderMatch[1]);
      const userId = request.headers.get('X-User-Id');
      if (!userId) {
        return errorResponse('UNAUTHORIZED', 'Cabecera X-User-Id requerida', 401, undefined, env);
      }

      const sessionError = await checkSessionValidity(request, env, userId);
      if (sessionError) return sessionError;

      await env.DB.prepare('DELETE FROM folders WHERE id = ? AND user_id = ?')
        .bind(folderId, userId)
        .run();

      return jsonResponse({
        success: true,
        data: { deleted_folder_id: folderId },
        timestamp: Date.now(),
      }, 200, {}, env);
    }

    // Endpoint not found
    return errorResponse('ENDPOINT_NOT_FOUND', `Ruta de API no encontrada: ${request.method} ${path}`, 404, undefined, env);

  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Error interno del servidor';
    return errorResponse('INTERNAL_SERVER_ERROR', message, 500, undefined, env);
  }
}
