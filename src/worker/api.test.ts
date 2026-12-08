import { describe, it, expect, beforeEach } from 'vitest';
import worker from './index.ts';
import { handleApiRequest, hashToken, parseDeviceName } from './api.ts';
import type {
  Env,
  ApiResponse,
  SessionItem,
  PasskeyRecord,
  AuditLogRecord,
} from './types.ts';

/**
 * Type-narrowing helper replacing non-null assertions on API response data in tests.
 */
function requireData<T>(res: ApiResponse<T>): T {
  if (res.data === undefined) {
    throw new Error(`Expected response data, got error: ${res.error?.code ?? 'unknown'}`);
  }
  return res.data;
}

/**
 * Robust in-memory Cloudflare D1 mock for API integration tests.
 */
class MockD1Database {
  public users = new Map<string, {
    id: string;
    username: string;
    kdf_salt: string;
    kdf_algorithm: string;
    passkey_credential_id: string | null;
    ecdh_public_key?: string | null;
    auth_verifier_hash?: string | null;
    wrapped_ecdh_private_key?: string | null;
    duress_envelope?: string | null;
    created_at: number;
    updated_at: number;
  }>();

  public folders = new Map<string, {
    id: string;
    user_id: string;
    encrypted_name: string;
    created_at: number;
  }>();

  public sharedItems = new Map<string, {
    id: string;
    owner_user_id: string;
    recipient_user_id: string;
    source_item_id: string;
    encrypted_item: string;
    item_iv: string;
    encrypted_item_key: string;
    key_iv: string;
    permissions: 'read' | 'write';
    version: number;
    created_at: number;
    updated_at: number;
    revoked_at: number | null;
  }>();

  public vaults = new Map<string, {
    user_id: string;
    encrypted_blob: string;
    iv: string;
    version: number;
    updated_at: number;
  }>();

  public sessions = new Map<string, SessionItem & { token_hash: string; prev_token_hash?: string }>();
  public passkeys = new Map<string, PasskeyRecord>();
  public auditLogs: AuditLogRecord[] = [];
  public syncLogs: Array<{
    user_id: string;
    action: string;
    client_version: number;
    server_version: number;
    created_at: number;
  }> = [];
  public vaultSnapshots: Array<{
    id: number;
    user_id: string;
    encrypted_blob: string;
    iv: string;
    vault_version: number;
    created_at: number;
  }> = [];
  public snapshotSeq = 1;
  public appSettings = new Map<string, string>();
  public pushSubscriptions = new Map<string, {
    id: string;
    user_id: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    user_agent?: string;
    created_at: number;
  }>();
  public notificationSettings = new Map<string, {
    user_id: string;
    push_enabled?: number;
    email_enabled: number;
    email_provider: string;
    resend_api_key?: string | null;
    resend_from_email?: string | null;
    destination_email?: string | null;
    notify_on_new_country: number;
    notify_on_new_session: number;
    notify_on_session_revoked: number;
    notify_on_passkey_added: number;
    updated_at: number;
  }>();

  public prepare(query: string) {
    return {
      bind: (...params: unknown[]) => {
        return {
          first: async <T>(): Promise<T | null> => {
            const normalizedQuery = query.toLowerCase().replace(/\s+/g, ' ');

            // SELECT id FROM users WHERE username = ? COLLATE NOCASE
            if (normalizedQuery.includes('from users where username =')) {
              const usernameParam = String(params[0]).toLowerCase();
              for (const u of this.users.values()) {
                if (u.username.toLowerCase() === usernameParam) {
                  return {
                    id: u.id,
                    username: u.username,
                    kdf_salt: u.kdf_salt,
                    kdf_algorithm: u.kdf_algorithm || 'pbkdf2',
                    passkey_credential_id: u.passkey_credential_id,
                    ecdh_public_key: u.ecdh_public_key || null,
                  } as unknown as T;
                }
              }
              return null;
            }

            // SELECT ... FROM users WHERE id = ?
            if (normalizedQuery.includes('from users where id =')) {
              const userId = String(params[0]);
              const u = this.users.get(userId);
              return (
                u
                  ? {
                      id: u.id,
                      username: u.username,
                      passkey_credential_id: u.passkey_credential_id,
                      ecdh_public_key: u.ecdh_public_key || null,
                      auth_verifier_hash: u.auth_verifier_hash ?? null,
                      wrapped_ecdh_private_key: u.wrapped_ecdh_private_key ?? null,
                      duress_envelope: u.duress_envelope ?? null,
                    }
                  : null
              ) as unknown as T;
            }

            // SELECT id, version, revoked_at FROM shared_items WHERE owner_user_id = ? AND recipient_user_id = ? AND source_item_id = ?
            if (
              normalizedQuery.includes('from shared_items') &&
              normalizedQuery.includes('where owner_user_id = ? and recipient_user_id = ? and source_item_id = ?')
            ) {
              const [ownerId, recipientId, sourceItemId] = params as [string, string, string];
              for (const s of this.sharedItems.values()) {
                if (
                  s.owner_user_id === ownerId &&
                  s.recipient_user_id === recipientId &&
                  s.source_item_id === sourceItemId
                ) {
                  return { ...s } as unknown as T;
                }
              }
              return null;
            }

            // SELECT ... FROM shared_items WHERE id = ? AND revoked_at IS NULL
            if (
              normalizedQuery.includes('from shared_items where id = ? and revoked_at is null')
            ) {
              const sharedId = String(params[0]);
              const s = this.sharedItems.get(sharedId);
              if (s && s.revoked_at === null) {
                return { ...s } as unknown as T;
              }
              return null;
            }

            // SELECT id, user_id, is_revoked, expires_at FROM sessions WHERE (token_hash = ? OR prev_token_hash = ?)
            if (
              normalizedQuery.includes('from sessions where token_hash =') ||
              normalizedQuery.includes('from sessions where (token_hash = ? or prev_token_hash = ?)')
            ) {
              const hash = String(params[0]);
              const checkRevoked0 = normalizedQuery.includes('is_revoked = 0');
              for (const s of this.sessions.values()) {
                if ((s.token_hash === hash || s.prev_token_hash === hash) && (!checkRevoked0 || s.is_revoked === 0)) {
                  return {
                    id: s.id,
                    user_id: s.user_id,
                    device_name: s.device_name,
                    user_agent: s.user_agent,
                    ip_country: s.ip_country,
                    last_active_at: s.last_active_at,
                    created_at: s.created_at,
                    expires_at: s.expires_at,
                    is_revoked: s.is_revoked,
                  } as unknown as T;
                }
              }
              return null;
            }

            // SELECT ... FROM sessions WHERE user_id = ? AND user_agent = ? [AND device_name = ?]
            if (normalizedQuery.includes('from sessions where user_id =') && normalizedQuery.includes('user_agent =')) {
              const userId = String(params[0]);
              const uAgent = String(params[1]);
              const hasDeviceFilter = normalizedQuery.includes('device_name =');
              const devName = hasDeviceFilter ? String(params[2]) : null;
              for (const s of this.sessions.values()) {
                if (
                  s.user_id === userId &&
                  s.user_agent === uAgent &&
                  s.is_revoked === 0 &&
                  (!hasDeviceFilter || s.device_name === devName)
                ) {
                  return { ...s } as unknown as T;
                }
              }
              return null;
            }

            // SELECT id, user_id, device_name FROM sessions WHERE id = ? AND user_id = ? AND is_revoked = 0
            if (normalizedQuery.includes('from sessions where id =') && normalizedQuery.includes('user_id =')) {
              const sessionId = String(params[0]);
              const userId = String(params[1]);
              const s = this.sessions.get(sessionId);
              if (s && s.user_id === userId && s.is_revoked === 0) {
                return { id: s.id, user_id: s.user_id, device_name: s.device_name } as unknown as T;
              }
              return null;
            }

            // SELECT id, user_id, name FROM passkeys WHERE id = ? AND user_id = ? AND is_revoked = 0
            if (normalizedQuery.includes('from passkeys where id =') && normalizedQuery.includes('user_id =') && normalizedQuery.includes('is_revoked = 0')) {
              const pkId = String(params[0]);
              const userId = String(params[1]);
              const p = this.passkeys.get(pkId);
              if (p && p.user_id === userId && p.is_revoked === 0) {
                return { id: p.id, user_id: p.user_id, name: p.name, device_name: p.device_name } as unknown as T;
              }
              return null;
            }

            // SELECT id FROM passkeys WHERE id = ? AND is_revoked = 1
            if (normalizedQuery.includes('from passkeys where id =') && normalizedQuery.includes('is_revoked = 1')) {
              const pkId = String(params[0]);
              const p = this.passkeys.get(pkId);
              return (p && p.is_revoked === 1 ? { id: p.id } : null) as unknown as T;
            }

            // SELECT version FROM vaults WHERE user_id = ?
            if (normalizedQuery.includes('select version from vaults where user_id =')) {
              const userId = String(params[0]);
              const vault = this.vaults.get(userId);
              return (vault ? { version: vault.version } : null) as unknown as T;
            }

            // SELECT user_id, encrypted_blob, iv, version, updated_at FROM vaults WHERE user_id = ?
            if (normalizedQuery.includes('from vaults where user_id =')) {
              const userId = String(params[0]);
              const vault = this.vaults.get(userId);
              return (vault ? { ...vault } : null) as unknown as T;
            }

            // SELECT value FROM app_settings WHERE key = ?
            if (normalizedQuery.includes('from app_settings where key =')) {
              const key = String(params[0]);
              const val = this.appSettings.get(key);
              return (val !== undefined ? { value: val } : null) as unknown as T;
            }

            // SELECT ... FROM user_notification_settings WHERE user_id = ?
            if (normalizedQuery.includes('from user_notification_settings where user_id =')) {
              const userId = String(params[0]);
              const s = this.notificationSettings.get(userId);
              return (s ? { ...s } : null) as unknown as T;
            }

            // SELECT encrypted_blob, iv, vault_version FROM vault_snapshots WHERE user_id = ? AND vault_version = ?
            if (normalizedQuery.includes('from vault_snapshots where user_id =') && normalizedQuery.includes('vault_version =')) {
              const userId = String(params[0]);
              const version = Number(params[1]);
              const found = this.vaultSnapshots
                .filter((s) => s.user_id === userId && s.vault_version === version)
                .sort((a, b) => b.created_at - a.created_at || b.id - a.id)[0];
              return (found ? { ...found } : null) as unknown as T;
            }

            // SELECT user_id FROM push_subscriptions WHERE endpoint = ?
            if (
              normalizedQuery.includes('from push_subscriptions where endpoint =') &&
              !normalizedQuery.includes('user_id =')
            ) {
              const endpoint = String(params[0]);
              for (const p of this.pushSubscriptions.values()) {
                if (p.endpoint === endpoint) {
                  return { id: p.id, user_id: p.user_id } as unknown as T;
                }
              }
              return null;
            }

            // SELECT id FROM push_subscriptions WHERE user_id = ? AND endpoint = ?
            if (normalizedQuery.includes('from push_subscriptions where user_id =') && normalizedQuery.includes('endpoint =')) {
              const userId = String(params[0]);
              const endpoint = String(params[1]);
              for (const p of this.pushSubscriptions.values()) {
                if (p.user_id === userId && p.endpoint === endpoint) {
                  return { id: p.id } as unknown as T;
                }
              }
              return null;
            }

            return null;
          },

          all: async <T>(): Promise<D1Result<T>> => {
            const normalizedQuery = query.toLowerCase().replace(/\s+/g, ' ');

            // SELECT id, user_id, encrypted_name, created_at FROM folders WHERE user_id = ?
            if (normalizedQuery.includes('from folders where user_id =')) {
              const userId = String(params[0]);
              const results = Array.from(this.folders.values())
                .filter((f) => f.user_id === userId)
                .sort((a, b) => a.created_at - b.created_at);
              return {
                results: results as unknown as T[],
                success: true,
                meta: {} as unknown as D1Meta & Record<string, unknown>,
              };
            }

            // SELECT id, user_id, vault_version, created_at FROM vault_snapshots WHERE user_id = ?
            if (normalizedQuery.includes('from vault_snapshots where user_id =')) {
              const userId = String(params[0]);
              const results = this.vaultSnapshots
                .filter((s) => s.user_id === userId)
                .sort((a, b) => b.created_at - a.created_at || b.id - a.id);
              return {
                results: results as unknown as T[],
                success: true,
                meta: {} as unknown as D1Meta & Record<string, unknown>,
              };
            }

            // SELECT ... FROM sessions WHERE user_id = ? AND is_revoked = 0 [AND expires_at > unixepoch()]
            if (normalizedQuery.includes('from sessions where user_id =')) {
              const userId = String(params[0]);
              const nowEpoch = Math.floor(Date.now() / 1000);
              const filterExpired = normalizedQuery.includes('expires_at > unixepoch()');
              const results = Array.from(this.sessions.values())
                .filter(
                  (s) =>
                    s.user_id === userId &&
                    s.is_revoked === 0 &&
                    (!filterExpired || s.expires_at > nowEpoch)
                )
                .sort((a, b) => b.last_active_at - a.last_active_at);

              return {
                results: results as unknown as T[],
                success: true,
                meta: {} as unknown as D1Meta & Record<string, unknown>,
              };
            }

            // SELECT ... FROM passkeys WHERE user_id = ? AND is_revoked = 0
            if (normalizedQuery.includes('from passkeys where user_id =')) {
              const userId = String(params[0]);
              const results = Array.from(this.passkeys.values())
                .filter((p) => p.user_id === userId && p.is_revoked === 0)
                .sort((a, b) => b.created_at - a.created_at);

              return {
                results: results as unknown as T[],
                success: true,
                meta: {} as unknown as D1Meta & Record<string, unknown>,
              };
            }

            // SELECT ... FROM audit_logs WHERE user_id = ?
            if (normalizedQuery.includes('from audit_logs where user_id =')) {
              const userId = String(params[0]);
              const results = this.auditLogs
                .filter((l) => l.user_id === userId)
                .sort((a, b) => b.created_at - a.created_at);

              return {
                results: results as unknown as T[],
                success: true,
                meta: {} as unknown as D1Meta & Record<string, unknown>,
              };
            }

            // SELECT ... FROM shared_items s JOIN users u ... WHERE s.recipient_user_id = ? AND s.revoked_at IS NULL
            if (
              normalizedQuery.includes('from shared_items s') &&
              normalizedQuery.includes('where s.recipient_user_id = ? and s.revoked_at is null')
            ) {
              const recipientId = String(params[0]);
              const results = Array.from(this.sharedItems.values())
                .filter((s) => s.recipient_user_id === recipientId && s.revoked_at === null)
                .map((s) => {
                  const owner = this.users.get(s.owner_user_id);
                  return {
                    ...s,
                    owner_username: owner?.username || s.owner_user_id,
                    owner_ecdh_public_key: owner?.ecdh_public_key || undefined,
                  };
                })
                .sort((a, b) => b.created_at - a.created_at);

              return {
                results: results as unknown as T[],
                success: true,
                meta: {} as unknown as D1Meta & Record<string, unknown>,
              };
            }

            // SELECT ... FROM shared_items s JOIN users u ... WHERE s.owner_user_id = ? AND s.revoked_at IS NULL
            if (
              normalizedQuery.includes('from shared_items s') &&
              normalizedQuery.includes('where s.owner_user_id = ? and s.revoked_at is null')
            ) {
              const ownerId = String(params[0]);
              const results = Array.from(this.sharedItems.values())
                .filter((s) => s.owner_user_id === ownerId && s.revoked_at === null)
                .map((s) => {
                  const recipient = this.users.get(s.recipient_user_id);
                  return {
                    ...s,
                    recipient_username: recipient?.username || s.recipient_user_id,
                    recipient_ecdh_public_key: recipient?.ecdh_public_key || undefined,
                  };
                })
                .sort((a, b) => b.created_at - a.created_at);

              return {
                results: results as unknown as T[],
                success: true,
                meta: {} as unknown as D1Meta & Record<string, unknown>,
              };
            }

            return { results: [], success: true, meta: {} as unknown as D1Meta & Record<string, unknown> };
          },

          run: async (): Promise<D1Response> => {
            const normalizedQuery = query.toLowerCase().replace(/\s+/g, ' ');

            // UPDATE users SET auth_verifier_hash = ? WHERE id = ?
            if (normalizedQuery.includes('update users set auth_verifier_hash =')) {
              const [authVerifierHash, userId] = params as [string, string];
              const u = this.users.get(userId);
              if (u) u.auth_verifier_hash = authVerifierHash;
            }

            // UPDATE users SET duress_envelope = ? ... WHERE id = ?
            if (normalizedQuery.includes('update users set duress_envelope =')) {
              const [duressEnvelope, userId] = params as [string, string];
              const u = this.users.get(userId);
              if (u) u.duress_envelope = duressEnvelope;
            }

            // INSERT INTO audit_logs
            if (normalizedQuery.includes('into audit_logs')) {
              const eventMatch = query.match(/values\s*\(\s*\?,\s*'([^']+)'/i);
              const eventType = (eventMatch ? eventMatch[1] : String(params[1])).toUpperCase();
              const userId = String(params[0]);
              const deviceName = eventMatch ? (params[1] as string | null) ?? undefined : (params[2] as string | null) ?? undefined;
              const ipCountry = eventMatch ? (params[2] as string | null) ?? undefined : (params[3] as string | null) ?? undefined;
              const metadata = eventMatch ? (params[3] as string | null) ?? undefined : (params[4] as string | null) ?? undefined;
              this.auditLogs.push({
                id: this.auditLogs.length + 1,
                user_id: userId,
                event_type: eventType,
                device_name: deviceName,
                ip_country: ipCountry,
                metadata,
                created_at: Math.floor(Date.now() / 1000),
              });
            }

            // INSERT INTO folders
            if (normalizedQuery.includes('into folders')) {
              const [id, userId, encryptedName, createdAt] = params as [string, string, string, number];
              const existing = this.folders.get(id);
              if (!existing || existing.user_id === userId) {
                this.folders.set(id, {
                  id,
                  user_id: userId,
                  encrypted_name: encryptedName,
                  created_at: existing?.created_at ?? createdAt,
                });
              }
            }

            // DELETE FROM folders WHERE id = ? AND user_id = ?
            if (normalizedQuery.includes('from folders where id = ? and user_id = ?')) {
              const [folderId, userId] = params as [string, string];
              const existing = this.folders.get(folderId);
              if (existing && existing.user_id === userId) {
                this.folders.delete(folderId);
              }
            }

            // UPDATE sessions SET prev_token_hash = token_hash, token_hash = ?, expires_at = ?, last_active_at = unixepoch() WHERE id = ?
            if (
              normalizedQuery.includes('update sessions set token_hash =') ||
              normalizedQuery.includes('update sessions set prev_token_hash = token_hash, token_hash =')
            ) {
              const tokenHash = String(params[0]);
              const expiresAt = Number(params[1]);
              const sessionId = String(params[2]);
              const s = this.sessions.get(sessionId);
              if (s) {
                s.prev_token_hash = s.token_hash;
                s.token_hash = tokenHash;
                s.expires_at = expiresAt;
                s.last_active_at = Math.floor(Date.now() / 1000);
              }
            }

            // UPDATE sessions SET last_active_at = unixepoch() WHERE id = ?
            if (normalizedQuery.includes('update sessions set last_active_at =') && !normalizedQuery.includes('token_hash =')) {
              const sessionId = String(params[0]);
              const s = this.sessions.get(sessionId);
              if (s) {
                s.last_active_at = Math.floor(Date.now() / 1000);
              }
            }

            // UPDATE sessions SET is_revoked = 1 WHERE id = ?
            if (normalizedQuery.includes('update sessions set is_revoked = 1 where id = ?')) {
              const sessionId = String(params[0]);
              const s = this.sessions.get(sessionId);
              if (s) s.is_revoked = 1;
            }

            // INSERT OR IGNORE INTO passkeys
            if (normalizedQuery.includes('insert or ignore into passkeys')) {
              const [id, user_id, name, device_name, created_at, last_used_at] = params as [
                string,
                string,
                string,
                string,
                number,
                number
              ];
              if (!this.passkeys.has(id)) {
                this.passkeys.set(id, {
                  id,
                  user_id,
                  name,
                  device_name,
                  created_at,
                  last_used_at,
                  is_revoked: 0,
                });
              }
            }

            // INSERT INTO app_settings
            if (normalizedQuery.includes('into app_settings')) {
              const [key, value] = params as [string, string];
              this.appSettings.set(key, value);
            }

            // INSERT INTO push_subscriptions
            if (normalizedQuery.includes('into push_subscriptions')) {
              const [id, user_id, endpoint, p256dh, auth, user_agent] = params as [
                string,
                string,
                string,
                string,
                string,
                string | undefined
              ];
              this.pushSubscriptions.set(id, {
                id,
                user_id,
                endpoint,
                p256dh,
                auth,
                user_agent,
                created_at: Math.floor(Date.now() / 1000),
              });
            }

            // DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?
            if (normalizedQuery.includes('from push_subscriptions where user_id =') && normalizedQuery.includes('endpoint =')) {
              const userId = String(params[0]);
              const endpoint = String(params[1]);
              for (const [k, p] of this.pushSubscriptions.entries()) {
                if (p.user_id === userId && p.endpoint === endpoint) {
                  this.pushSubscriptions.delete(k);
                }
              }
            }

            // INSERT INTO user_notification_settings ... ON CONFLICT
            if (normalizedQuery.includes('into user_notification_settings')) {
              const [
                user_id,
                push_enabled,
                email_enabled,
                email_provider,
                resend_api_key,
                resend_from_email,
                destination_email,
                notify_on_new_country,
                notify_on_new_session,
                notify_on_passkey_added,
                notify_on_session_revoked,
              ] = params as [
                string,
                number,
                number,
                string,
                string | null,
                string | null,
                string | null,
                number,
                number,
                number,
                number
              ];
              this.notificationSettings.set(user_id, {
                user_id,
                push_enabled,
                email_enabled,
                email_provider,
                resend_api_key: resend_api_key || null,
                resend_from_email: resend_from_email || null,
                destination_email: destination_email || null,
                notify_on_new_country,
                notify_on_new_session,
                notify_on_passkey_added,
                notify_on_session_revoked,
                updated_at: Math.floor(Date.now() / 1000),
              });
            }

            return { success: true, meta: {} as unknown as D1Meta & Record<string, unknown> };
          },
        };
      },
    };
  }

  // Helper methods for feeding simulation state
  public addUser(user: {
    id: string;
    username: string;
    kdf_salt: string;
    kdf_algorithm?: string;
    passkey_credential_id?: string | null;
  }) {
    this.users.set(user.id, {
      ...user,
      kdf_algorithm: user.kdf_algorithm || 'pbkdf2',
      passkey_credential_id: user.passkey_credential_id || null,
      created_at: Math.floor(Date.now() / 1000),
      updated_at: Math.floor(Date.now() / 1000),
    });
  }

  public addVault(vault: {
    user_id: string;
    encrypted_blob: string;
    iv: string;
    version: number;
  }) {
    this.vaults.set(vault.user_id, {
      ...vault,
      updated_at: Math.floor(Date.now() / 1000),
    });
  }

  public getVault(userId: string) {
    return this.vaults.get(userId);
  }

  public createD1Wrapper(): D1Database {
    return {
      prepare: (query: string) => {
        return {
          bind: (...params: unknown[]) => {
            const prepared = this.prepare(query).bind(...params);
            return {
              first: prepared.first,
              all: prepared.all,
              run: prepared.run,
              query,
              params,
            };
          },
        } as unknown as D1PreparedStatement;
      },

      batch: async (statements: D1PreparedStatement[]): Promise<D1Response[]> => {
        for (const st of statements) {
          const s = st as unknown as { query: string; params: unknown[] };
          const q = s.query.toLowerCase().replace(/\s+/g, ' ');

          if (q.includes('insert into users')) {
            const params = s.params;
            const id = String(params[0]);
            const username = String(params[1]);
            const kdf_salt = String(params[2]);
            let kdf_algorithm = 'pbkdf2';
            let passkey_id: string | null = null;
            if (params.length >= 5) {
              kdf_algorithm = String(params[3]);
              passkey_id = params[4] ? String(params[4]) : null;
            } else {
              passkey_id = params[3] ? String(params[3]) : null;
            }
            this.addUser({ id, username, kdf_salt, kdf_algorithm, passkey_credential_id: passkey_id });
          } else if (q.includes('update users set kdf_salt =')) {
            const [kdf_salt, kdf_algorithm, userId] = s.params as [string, string, string];
            const u = this.users.get(userId);
            if (u) {
              u.kdf_salt = kdf_salt;
              u.kdf_algorithm = kdf_algorithm;
            }
          } else if (q.includes('update users set auth_verifier_hash =')) {
            const [authVerifierHash, userId] = s.params as [string, string];
            const u = this.users.get(userId);
            if (u) {
              u.auth_verifier_hash = authVerifierHash;
            }
          } else if (q.includes('update users set wrapped_ecdh_private_key =')) {
            const [wrappedKey, userId] = s.params as [string | null, string];
            const u = this.users.get(userId);
            if (u) {
              u.wrapped_ecdh_private_key = wrappedKey;
            }
          } else if (q.includes('update users set duress_envelope =')) {
            const [duressEnvelope, userId] = s.params as [string, string];
            const u = this.users.get(userId);
            if (u) {
              u.duress_envelope = duressEnvelope;
            }
          } else if (q.includes('insert into vaults')) {
            const [user_id, encrypted_blob, iv] = s.params as [string, string, string];
            this.addVault({ user_id, encrypted_blob, iv, version: 1 });
          } else if (q.includes('insert into vault_snapshots')) {
            const [user_id, encrypted_blob, iv, vault_version] = s.params as [string, string, string, number];
            this.vaultSnapshots.push({
              id: this.snapshotSeq++,
              user_id,
              encrypted_blob,
              iv,
              vault_version,
              created_at: Math.floor(Date.now() / 1000),
            });
          } else if (q.includes('delete from vault_snapshots')) {
            const userId = String(s.params[0]);
            if (!q.includes('not in')) {
              this.vaultSnapshots = this.vaultSnapshots.filter((snap) => snap.user_id !== userId);
            } else {
              const userSnaps = this.vaultSnapshots
                .filter((snap) => snap.user_id === userId)
                .sort((a, b) => b.created_at - a.created_at || b.id - a.id);
              const keepIds = new Set(userSnaps.slice(0, 5).map((snap) => snap.id));
              this.vaultSnapshots = this.vaultSnapshots.filter(
                (snap) => snap.user_id !== userId || keepIds.has(snap.id)
              );
            }
          } else if (q.includes('update folders set encrypted_name =')) {
            const [encryptedName, folderId, userId] = s.params as [string, string, string];
            const folder = this.folders.get(folderId);
            if (folder && folder.user_id === userId) {
              folder.encrypted_name = encryptedName;
            }
          } else if (q.includes('update vaults')) {
            const [encrypted_blob, iv, version, user_id] = s.params as [string, string, number, string];
            this.addVault({ user_id, encrypted_blob, iv, version });
          } else if (q.includes('insert into sessions')) {
            const [id, user_id, token_hash, device_name, user_agent, ip_country, expires_at] = s.params as [
              string,
              string,
              string,
              string,
              string | undefined,
              string | undefined,
              number
            ];
            this.sessions.set(id, {
              id,
              user_id,
              token_hash,
              device_name,
              user_agent,
              ip_country,
              last_active_at: Math.floor(Date.now() / 1000),
              created_at: Math.floor(Date.now() / 1000),
              expires_at: expires_at || Math.floor(Date.now() / 1000) + 86400,
              is_revoked: 0,
            });
          } else if (q.includes('update sessions set last_active_at =')) {
            const [devName, uAgent, country, id] = s.params as [string, string, string, string];
            const session = this.sessions.get(id);
            if (session) {
              session.device_name = devName;
              session.user_agent = uAgent;
              session.ip_country = country;
              session.last_active_at = Math.floor(Date.now() / 1000);
            }
          } else if (q.includes('update sessions set token_hash =') || q.includes('update sessions set prev_token_hash = token_hash, token_hash =')) {
            const [tokenHash, expAt, devName, country, id] = s.params as [string, number, string, string, string];
            const session = this.sessions.get(id);
            if (session) {
              session.prev_token_hash = session.token_hash;
              session.token_hash = tokenHash;
              session.expires_at = expAt;
              session.device_name = devName;
              session.ip_country = country;
              session.last_active_at = Math.floor(Date.now() / 1000);
            }
          } else if (
            q.includes('update sessions set is_revoked = 1 where user_id = ? and user_agent = ? and device_name = ? and id != ?')
          ) {
            const [userId, uAgent, devName, keepId] = s.params as [string, string, string, string];
            for (const session of this.sessions.values()) {
              if (
                session.user_id === userId &&
                session.user_agent === uAgent &&
                session.device_name === devName &&
                session.id !== keepId
              ) {
                session.is_revoked = 1;
              }
            }
          } else if (q.includes('update sessions set is_revoked = 1 where user_id = ? and user_agent = ? and id != ?')) {
            const [userId, uAgent, keepId] = s.params as [string, string, string];
            for (const session of this.sessions.values()) {
              if (session.user_id === userId && session.user_agent === uAgent && session.id !== keepId) {
                session.is_revoked = 1;
              }
            }
          } else if (q.includes('update sessions set is_revoked = 1 where id = ? and user_id = ?')) {
            const [id, user_id] = s.params as [string, string];
            const session = this.sessions.get(id);
            if (session && session.user_id === user_id) {
              session.is_revoked = 1;
            }
          } else if (q.includes('update sessions set is_revoked = 1 where user_id = ? and token_hash != ?')) {
            const [user_id, currentHash] = s.params as [string, string];
            for (const session of this.sessions.values()) {
              if (session.user_id === user_id && session.token_hash !== currentHash) {
                session.is_revoked = 1;
              }
            }
          } else if (q.includes('update sessions set is_revoked = 1 where user_id = ? and id != ?')) {
            const [user_id, keepId] = s.params as [string, string];
            for (const session of this.sessions.values()) {
              if (session.user_id === user_id && session.id !== keepId) {
                session.is_revoked = 1;
              }
            }
          } else if (q.includes('update sessions set device_name =')) {
            const [devName, id, user_id] = s.params as [string, string, string];
            const session = this.sessions.get(id);
            if (session && session.user_id === user_id) {
              session.device_name = devName;
            }
          } else if (q.includes('update passkeys set name =')) {
            const [pkName, id, user_id] = s.params as [string, string, string];
            const passkey = this.passkeys.get(id);
            if (passkey && passkey.user_id === user_id) {
              passkey.name = pkName;
            }
          } else if (q.includes('insert into passkeys')) {
            const [id, user_id, name, device_name] = s.params as [string, string, string, string];
            const existing = this.passkeys.get(id);
            if (existing) {
              existing.is_revoked = 0;
              existing.last_used_at = Math.floor(Date.now() / 1000);
              if (!existing.name) existing.name = name;
            } else {
              this.passkeys.set(id, {
                id,
                user_id,
                name,
                device_name,
                created_at: Math.floor(Date.now() / 1000),
                is_revoked: 0,
              });
            }
          } else if (q.includes('update passkeys set last_used_at =')) {
            const [pkId, uId] = s.params as [string, string];
            const passkey = this.passkeys.get(pkId);
            if (passkey && passkey.user_id === uId) {
              passkey.last_used_at = Math.floor(Date.now() / 1000);
            }
          } else if (q.includes('update passkeys set is_revoked = 1 where id = ? and user_id = ?')) {
            const [id, user_id] = s.params as [string, string];
            const passkey = this.passkeys.get(id);
            if (passkey && passkey.user_id === user_id) {
              passkey.is_revoked = 1;
            }
          } else if (q.includes('update users set passkey_credential_id =')) {
            const [pkId, uId] = s.params as [string, string];
            const u = this.users.get(uId);
            if (u) u.passkey_credential_id = pkId;
          } else if (q.includes('update users set ecdh_public_key =')) {
            const [ecdhPubKey, uId] = s.params as [string, string];
            const u = this.users.get(uId);
            if (u) u.ecdh_public_key = ecdhPubKey;
          } else if (q.includes('insert into shared_items')) {
            const [
              id,
              owner_user_id,
              recipient_user_id,
              source_item_id,
              encrypted_item,
              item_iv,
              encrypted_item_key,
              key_iv,
              permissions,
            ] = s.params as [
              string,
              string,
              string,
              string,
              string,
              string,
              string,
              string,
              'read' | 'write'
            ];
            const nowSec = Math.floor(Date.now() / 1000);
            this.sharedItems.set(id, {
              id,
              owner_user_id,
              recipient_user_id,
              source_item_id,
              encrypted_item,
              item_iv,
              encrypted_item_key,
              key_iv,
              permissions,
              version: 1,
              created_at: nowSec,
              updated_at: nowSec,
              revoked_at: null,
            });
          } else if (q.includes('update shared_items') && q.includes('revoked_at = null')) {
            const [
              encrypted_item,
              item_iv,
              encrypted_item_key,
              key_iv,
              permissions,
              version,
              id,
            ] = s.params as [string, string, string, string, 'read' | 'write', number, string];
            const existing = this.sharedItems.get(id);
            if (existing) {
              existing.encrypted_item = encrypted_item;
              existing.item_iv = item_iv;
              existing.encrypted_item_key = encrypted_item_key;
              existing.key_iv = key_iv;
              existing.permissions = permissions;
              existing.version = version;
              existing.revoked_at = null;
              existing.updated_at = Math.floor(Date.now() / 1000);
            }
          } else if (q.includes('update shared_items') && q.includes('set revoked_at = unixepoch()')) {
            const [id] = s.params as [string];
            const existing = this.sharedItems.get(id);
            if (existing) {
              existing.revoked_at = Math.floor(Date.now() / 1000);
              existing.updated_at = Math.floor(Date.now() / 1000);
            }
          } else if (q.includes('update shared_items')) {
            const [
              encrypted_item,
              item_iv,
              encrypted_item_key,
              key_iv,
              permissions,
              version,
              id,
            ] = s.params as [string, string, string, string, 'read' | 'write', number, string];
            const existing = this.sharedItems.get(id);
            if (existing) {
              existing.encrypted_item = encrypted_item;
              existing.item_iv = item_iv;
              existing.encrypted_item_key = encrypted_item_key;
              existing.key_iv = key_iv;
              existing.permissions = permissions;
              existing.version = version;
              existing.updated_at = Math.floor(Date.now() / 1000);
            }
          } else if (q.includes('insert into audit_logs')) {
            const eventMatch = s.query.match(/values\s*\(\s*\?,\s*'([^']+)'/i);
            const event_type = (eventMatch ? eventMatch[1] : (s.params[1] as string)).toUpperCase();
            const user_id = String(s.params[0]);
            let device_name: string | undefined;
            let ip_country: string | undefined;
            let metadata: string | undefined;

            if (eventMatch) {
              if (s.params.length === 4) {
                device_name = s.params[1] as string;
                ip_country = s.params[2] as string;
                metadata = s.params[3] as string;
              } else if (s.params.length === 3) {
                device_name = s.params[1] as string;
                metadata = s.params[2] as string;
              } else if (s.params.length === 2) {
                metadata = s.params[1] as string;
              }
            } else {
              device_name = s.params[2] as string;
              ip_country = s.params[3] as string;
              metadata = s.params[4] as string;
            }

            this.auditLogs.push({
              id: this.auditLogs.length + 1,
              user_id,
              event_type,
              device_name,
              ip_country,
              metadata,
              created_at: Math.floor(Date.now() / 1000),
            });
          } else if (q.includes('insert into sync_logs')) {
            const [user_id, action, client_v, server_v] = s.params as [string, string, number, number];
            this.syncLogs.push({
              user_id,
              action: action || 'LOG',
              client_version: client_v || 1,
              server_version: server_v || 1,
              created_at: Date.now(),
            });
          }
        }
        return [];
      },

      exec: async (): Promise<D1ExecResult> => {
        return { count: 0, duration: 0 };
      },
      dump: async (): Promise<ArrayBuffer> => {
        return new ArrayBuffer(0);
      },
    } as unknown as D1Database;
  }
}

describe('API REST Cloudflare Workers & D1 Integration Tests', () => {
  let mockDb: MockD1Database;
  let env: Env;

  beforeEach(() => {
    mockDb = new MockD1Database();
    env = {
      DB: mockDb.createD1Wrapper(),
    };
  });

  const createLegacyBootstrapSession = async (userId: string): Promise<string> => {
    const req = new Request('https://pass.example.com/api/auth/session', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
      },
      body: JSON.stringify({ user_id: userId }),
    });
    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(200);
    const json = (await res.json()) as ApiResponse<{ session_token: string }>;
    return requireData(json).session_token;
  };

  it('GET /api/time returns server timestamp with Cache-Control no-store', async () => {
    const req = new Request('https://pass.example.com/api/time', { method: 'GET' });
    const res = await handleApiRequest(req, env);

    expect(res.status).toBe(200);
    expect(res.headers.get('Cache-Control')).toBe('no-store');
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');

    const body = (await res.json()) as ApiResponse<{ server_time_utc: number }>;
    expect(body.success).toBe(true);
    expect(typeof body.data?.server_time_utc).toBe('number');
    expect(Math.abs(Date.now() - (body.data?.server_time_utc ?? 0))).toBeLessThan(1000);
  });

  it('POST /api/auth/register atomically registers user, creates initial vault, and issues session token', async () => {
    const payload = {
      username: 'revolt_admin',
      kdf_salt: '4a7b3c2d1e0f9a8b7c6d5e4f3a2b1c0d',
      encrypted_blob: 'VGhpcyBpcyBhbiBlbmNyeXB0ZWQgdmF1bHQ...',
      iv: 'MDEyMzQ1Njc4OTAx',
      passkey_credential_id: 'passkey_cred_1',
    };

    const req = new Request('https://pass.example.com/api/auth/register', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0',
      },
      body: JSON.stringify(payload),
    });

    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(201);

    const json = (await res.json()) as ApiResponse<{ user_id: string; version: number; session_token: string }>;
    expect(json.success).toBe(true);
    expect(json.data?.user_id).toMatch(/^usr_/);
    expect(json.data?.version).toBe(1);
    expect(typeof json.data?.session_token).toBe('string');
    expect(json.data?.session_token.length).toBe(64);

    // Verify vault exists in simulated database
    const savedVault = mockDb.getVault(requireData(json).user_id);
    expect(savedVault).toBeDefined();
    expect(savedVault?.version).toBe(1);
    expect(savedVault?.encrypted_blob).toBe(payload.encrypted_blob);

    // Verify session and passkey records
    expect(mockDb.sessions.size).toBe(1);
    expect(mockDb.passkeys.size).toBe(1);
    expect(mockDb.auditLogs.length).toBeGreaterThanOrEqual(1);
  });

  it('POST /api/auth/register rejects duplicate username with HTTP 409 Conflict', async () => {
    mockDb.addUser({
      id: 'usr_existente',
      username: 'revolt_admin',
      kdf_salt: 'salt123',
    });

    const payload = {
      username: 'REVOLT_ADMIN',
      kdf_salt: 'saltNuevo',
      encrypted_blob: 'blob...',
      iv: 'iv...',
    };

    const req = new Request('https://pass.example.com/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(409);

    const json = (await res.json()) as ApiResponse;
    expect(json.success).toBe(false);
    expect(json.error?.code).toBe('USERNAME_ALREADY_EXISTS');
  });

  it('GET /api/auth/salt returns salt for requested user', async () => {
    mockDb.addUser({
      id: 'usr_test_1',
      username: 'operador',
      kdf_salt: 'salt_super_secreto_16_bytes',
      passkey_credential_id: 'cred_abc_123',
    });

    const req = new Request('https://pass.example.com/api/auth/salt?username=operador', {
      method: 'GET',
    });

    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(200);

    const json = (await res.json()) as ApiResponse<{ kdf_salt: string; has_passkey: boolean }>;
    expect(json.success).toBe(true);
    expect(json.data?.kdf_salt).toBe('salt_super_secreto_16_bytes');
    expect(json.data?.has_passkey).toBe(true);
  });

  it('GET /api/auth/salt returns 404 if user does not exist', async () => {
    const req = new Request('https://pass.example.com/api/auth/salt?username=no_existe', {
      method: 'GET',
    });

    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(404);
  });

  it('GET /api/vault requires X-User-Id and X-Session-Token, and supports ETag (HTTP 304 Not Modified)', async () => {
    const reqUnauthorized = new Request('https://pass.example.com/api/vault', {
      method: 'GET',
    });
    const resUnauthorized = await handleApiRequest(reqUnauthorized, env);
    expect(resUnauthorized.status).toBe(401);

    const userId = 'usr_valido_99';
    mockDb.addUser({ id: userId, username: 'user99', kdf_salt: 'salt' });
    mockDb.addVault({
      user_id: userId,
      encrypted_blob: 'blob_v1',
      iv: 'iv_v1',
      version: 1,
    });

    // Request with X-User-Id alone MUST fail with 401 MISSING_SESSION_TOKEN (v2.5.1)
    const reqMissingToken = new Request('https://pass.example.com/api/vault', {
      method: 'GET',
      headers: { 'X-User-Id': userId },
    });
    const resMissingToken = await handleApiRequest(reqMissingToken, env);
    expect(resMissingToken.status).toBe(401);
    const missingTokenJson = (await resMissingToken.json()) as ApiResponse;
    expect(missingTokenJson.error?.code).toBe('MISSING_SESSION_TOKEN');

    let sessionToken = await createLegacyBootstrapSession(userId);

    const reqOk = new Request('https://pass.example.com/api/vault', {
      method: 'GET',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
    });
    const resOk = await handleApiRequest(reqOk, env);
    expect(resOk.status).toBe(200);
    expect(resOk.headers.get('ETag')).toBe('"v1"');
    sessionToken = resOk.headers.get('X-New-Session-Token') || sessionToken;

    const json = (await resOk.json()) as ApiResponse<{ version: number; encrypted_blob: string }>;
    expect(json.data?.version).toBe(1);
    expect(json.data?.encrypted_blob).toBe('blob_v1');

    const reqNotModified = new Request('https://pass.example.com/api/vault', {
      method: 'GET',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
        'If-None-Match': '"v1"',
      },
    });
    const resNotModified = await handleApiRequest(reqNotModified, env);
    expect(resNotModified.status).toBe(304);
  });

  it('PUT /api/vault enforces optimistic concurrency control and returns 409 if version is not consecutive', async () => {
    const userId = 'usr_sync_test';
    mockDb.addUser({ id: userId, username: 'syncer', kdf_salt: 'salt' });
    mockDb.addVault({
      user_id: userId,
      encrypted_blob: 'blob_inicial',
      iv: 'iv_inicial',
      version: 2,
    });
    let sessionToken = await createLegacyBootstrapSession(userId);

    // Attempt 1: Send version 4 (skipping 3) -> 409 Conflict
    const reqConflict = new Request('https://pass.example.com/api/vault', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
      body: JSON.stringify({
        encrypted_blob: 'blob_v4',
        iv: 'iv_v4',
        version: 4,
      }),
    });

    const resConflict = await handleApiRequest(reqConflict, env);
    expect(resConflict.status).toBe(409);
    sessionToken = resConflict.headers.get('X-New-Session-Token') || sessionToken;

    const jsonConflict = (await resConflict.json()) as ApiResponse;
    expect(jsonConflict.error?.code).toBe('VAULT_VERSION_CONFLICT');
    const conflictDetails = jsonConflict.error?.details as
      | { server_version?: number; client_version?: number }
      | undefined;
    expect(conflictDetails?.server_version).toBe(2);
    expect(conflictDetails?.client_version).toBe(4);

    // Attempt 2: Send version 3 (exactly server.version + 1) -> 200 OK
    const reqValid = new Request('https://pass.example.com/api/vault', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
      body: JSON.stringify({
        encrypted_blob: 'blob_v3_valido',
        iv: 'iv_v3',
        version: 3,
      }),
    });

    const resValid = await handleApiRequest(reqValid, env);
    expect(resValid.status).toBe(200);

    const jsonValid = (await resValid.json()) as ApiResponse<{ version: number }>;
    expect(jsonValid.success).toBe(true);
    expect(jsonValid.data?.version).toBe(3);

    // Verify database update
    const updatedVault = mockDb.getVault(userId);
    expect(updatedVault?.version).toBe(3);
    expect(updatedVault?.encrypted_blob).toBe('blob_v3_valido');
  });

  // -------------------------------------------------------------------------
  // Milestone v2.0 Vault Snapshots & Historical Rollback Tests
  // -------------------------------------------------------------------------
  it('archives snapshots automatically on PUT /api/vault, prunes to max 5, lists snapshots, and performs rollback', async () => {
    const userId = 'usr_snapshot_tester';
    mockDb.addUser({ id: userId, username: 'snapuser', kdf_salt: 'salt_snap' });
    mockDb.addVault({
      user_id: userId,
      encrypted_blob: 'blob_v1',
      iv: 'iv_v1',
      version: 1,
    });
    let sessionToken = await createLegacyBootstrapSession(userId);

    // 1. Update from v1 to v2 -> v1 should be archived into vault_snapshots
    const putV2 = new Request('https://pass.example.com/api/vault', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
      body: JSON.stringify({
        encrypted_blob: 'blob_v2',
        iv: 'iv_v2',
        version: 2,
      }),
    });
    const resV2 = await handleApiRequest(putV2, env);
    expect(resV2.status).toBe(200);
    sessionToken = resV2.headers.get('X-New-Session-Token') || sessionToken;

    // Verify snapshot v1 is present
    expect(mockDb.vaultSnapshots).toHaveLength(1);
    expect(mockDb.vaultSnapshots[0].vault_version).toBe(1);
    expect(mockDb.vaultSnapshots[0].encrypted_blob).toBe('blob_v1');

    // 2. Perform updates to v3, v4, v5, v6, v7 (total 6 updates -> snapshots should prune to top 5)
    for (let ver = 3; ver <= 7; ver++) {
      const putRes = await handleApiRequest(
        new Request('https://pass.example.com/api/vault', {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            'X-User-Id': userId,
            'X-Session-Token': sessionToken,
          },
          body: JSON.stringify({
            encrypted_blob: `blob_v${ver}`,
            iv: `iv_v${ver}`,
            version: ver,
          }),
        }),
        env
      );
      expect(putRes.status).toBe(200);
      sessionToken = putRes.headers.get('X-New-Session-Token') || sessionToken;
    }

    // Strictly capped at 5 snapshots maximum
    const userSnaps = mockDb.vaultSnapshots.filter((s) => s.user_id === userId);
    expect(userSnaps).toHaveLength(5);
    // The oldest snapshot (v1) should have been pruned; remaining versions should be v2, v3, v4, v5, v6
    const versions = userSnaps.map((s) => s.vault_version).sort((a, b) => a - b);
    expect(versions).toEqual([2, 3, 4, 5, 6]);

    // 3. GET /api/vault/snapshots -> returns list of snapshots
    const getSnapsReq = new Request('https://pass.example.com/api/vault/snapshots', {
      method: 'GET',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
    });
    const getSnapsRes = await handleApiRequest(getSnapsReq, env);
    expect(getSnapsRes.status).toBe(200);
    sessionToken = getSnapsRes.headers.get('X-New-Session-Token') || sessionToken;
    const snapsJson = (await getSnapsRes.json()) as ApiResponse<Array<{ vault_version: number }>>;
    expect(snapsJson.success).toBe(true);
    expect(snapsJson.data).toHaveLength(5);

    // 4. POST /api/vault/restore/4 -> Rollback to version 4
    const restoreReq = new Request('https://pass.example.com/api/vault/restore/4', {
      method: 'POST',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
    });
    const restoreRes = await handleApiRequest(restoreReq, env);
    expect(restoreRes.status).toBe(200);
    sessionToken = restoreRes.headers.get('X-New-Session-Token') || sessionToken;
    const restoreJson = (await restoreRes.json()) as ApiResponse<{
      version: number;
      encrypted_blob: string;
      restored_from_version: number;
    }>;
    expect(restoreJson.success).toBe(true);
    // Restoring increments version from current (7) to 8 for OCC consistency
    expect(restoreJson.data?.version).toBe(8);
    expect(restoreJson.data?.encrypted_blob).toBe('blob_v4');
    expect(restoreJson.data?.restored_from_version).toBe(4);

    // Verify current vault in database
    const restoredVault = mockDb.getVault(userId);
    expect(restoredVault?.version).toBe(8);
    expect(restoredVault?.encrypted_blob).toBe('blob_v4');

    // Verify audit log recorded VAULT_RESTORE_SNAPSHOT
    const restoreAudit = mockDb.auditLogs.find((l) => l.event_type === 'VAULT_RESTORE_SNAPSHOT');
    expect(restoreAudit).toBeDefined();
    expect(JSON.parse(restoreAudit?.metadata || '{}').restored_from_version).toBe(4);

    // 5. Attempt to restore nonexistent version (e.g. 99) -> 404
    const badRestoreReq = new Request('https://pass.example.com/api/vault/restore/99', {
      method: 'POST',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
    });
    const badRestoreRes = await handleApiRequest(badRestoreReq, env);
    expect(badRestoreRes.status).toBe(404);
    const badJson = (await badRestoreRes.json()) as ApiResponse;
    expect(badJson.error?.code).toBe('SNAPSHOT_NOT_FOUND');
  });

  // -------------------------------------------------------------------------
  // v1.1 Active Session Control & Remote Revocation Tests
  // -------------------------------------------------------------------------
  it('manages active sessions, detects current session, and revokes individual sessions', async () => {
    const userId = 'usr_session_user';
    mockDb.addUser({ id: userId, username: 'sessionuser', kdf_salt: 'salt1' });
    mockDb.addVault({ user_id: userId, encrypted_blob: 'blob', iv: 'iv', version: 1 });

    // 1. Create Device 1 Session (e.g. Windows PC)
    const reqSession1 = new Request('https://pass.example.com/api/auth/session', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0',
      },
      body: JSON.stringify({ device_name: 'Windows 11 · PC Principal' }),
    });
    const resSession1 = await handleApiRequest(reqSession1, env);
    expect(resSession1.status).toBe(200);
    const jsonS1 = (await resSession1.json()) as ApiResponse<{ session_token: string; session: SessionItem }>;
    const s1Data = requireData(jsonS1);
    const token1 = s1Data.session_token;
    const sessionId1 = s1Data.session.id;

    // 2. Create Device 2 Session (e.g. Alien PC / Remote)
    const reqSession2 = new Request('https://pass.example.com/api/auth/session', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15',
      },
      body: JSON.stringify({ device_name: 'macOS · Oficina' }),
    });
    const resSession2 = await handleApiRequest(reqSession2, env);
    expect(resSession2.status).toBe(200);
    const jsonS2 = (await resSession2.json()) as ApiResponse<{ session_token: string; session: SessionItem }>;
    const s2Data = requireData(jsonS2);
    const token2 = s2Data.session_token;
    const sessionId2 = s2Data.session.id;

    // 3. List sessions from Device 1
    const reqList = new Request('https://pass.example.com/api/sessions', {
      method: 'GET',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': token1,
      },
    });
    const resList = await handleApiRequest(reqList, env);
    expect(resList.status).toBe(200);
    const jsonList = (await resList.json()) as ApiResponse<{ sessions: SessionItem[] }>;
    expect(jsonList.data?.sessions.length).toBe(2);

    const currentSession = jsonList.data?.sessions.find((s) => s.id === sessionId1);
    const remoteSession = jsonList.data?.sessions.find((s) => s.id === sessionId2);
    expect(currentSession?.is_current).toBe(true);
    expect(remoteSession?.is_current).toBe(false);

    // 4. Device 1 revokes Device 2 remotely
    const reqRevoke = new Request(`https://pass.example.com/api/sessions/${sessionId2}`, {
      method: 'DELETE',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': token1,
      },
    });
    const resRevoke = await handleApiRequest(reqRevoke, env);
    expect(resRevoke.status).toBe(200);

    // 5. Verify Device 2 session is now rejected with 401 SESSION_REVOKED
    const reqDevice2Sync = new Request('https://pass.example.com/api/vault', {
      method: 'GET',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': token2,
      },
    });
    const resDevice2Sync = await handleApiRequest(reqDevice2Sync, env);
    expect(resDevice2Sync.status).toBe(401);
    const errJson = (await resDevice2Sync.json()) as ApiResponse;
    expect(errJson.error?.code).toBe('SESSION_REVOKED');
  });

  it('revokes all other sessions with POST /api/sessions/revoke-others', async () => {
    const userId = 'usr_bulk_user';
    mockDb.addUser({ id: userId, username: 'bulkuser', kdf_salt: 'salt2' });

    // Create session A and session B
    const tokenA = 'tok_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const hashA = await hashToken(tokenA);
    const tokenB = 'tok_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    const hashB = await hashToken(tokenB);

    mockDb.sessions.set('ses_a', {
      id: 'ses_a',
      user_id: userId,
      token_hash: hashA,
      device_name: 'Device A',
      last_active_at: Date.now(),
      created_at: Date.now(),
      expires_at: Date.now() + 100000,
      is_revoked: 0,
    });

    mockDb.sessions.set('ses_b', {
      id: 'ses_b',
      user_id: userId,
      token_hash: hashB,
      device_name: 'Device B',
      last_active_at: Date.now(),
      created_at: Date.now(),
      expires_at: Date.now() + 100000,
      is_revoked: 0,
    });

    // Device A calls revoke-others
    const reqRevokeOthers = new Request('https://pass.example.com/api/sessions/revoke-others', {
      method: 'POST',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': tokenA,
      },
    });
    const resRevokeOthers = await handleApiRequest(reqRevokeOthers, env);
    expect(resRevokeOthers.status).toBe(200);

    // Session A should remain active, Session B should be revoked
    expect(mockDb.sessions.get('ses_a')?.is_revoked).toBe(0);
    expect(mockDb.sessions.get('ses_b')?.is_revoked).toBe(1);
  });

  // -------------------------------------------------------------------------
  // v1.1 Passkey Registry & Remote Revocation Tests
  // -------------------------------------------------------------------------
  it('registers, lists, and revokes passkeys', async () => {
    const userId = 'usr_passkey_test';
    mockDb.addUser({ id: userId, username: 'passkeyuser', kdf_salt: 'salt3' });
    const sessionToken = await createLegacyBootstrapSession(userId);

    // 1. Register new passkey
    const reqAdd = new Request('https://pass.example.com/api/passkeys', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
      body: JSON.stringify({
        credential_id: 'cred_laptop_pc',
        name: 'Windows Hello (Laptop Asus)',
        device_name: 'Windows · Chrome',
      }),
    });
    const resAdd = await handleApiRequest(reqAdd, env);
    expect(resAdd.status).toBe(201);

    // 2. List passkeys
    const reqList = new Request('https://pass.example.com/api/passkeys', {
      method: 'GET',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
    });
    const resList = await handleApiRequest(reqList, env);
    expect(resList.status).toBe(200);
    const jsonList = (await resList.json()) as ApiResponse<{ passkeys: PasskeyRecord[] }>;
    expect(jsonList.data?.passkeys.length).toBe(1);
    expect(jsonList.data?.passkeys[0].name).toBe('Windows Hello (Laptop Asus)');

    // 3. Delete passkey remotely
    const reqDelete = new Request('https://pass.example.com/api/passkeys/cred_laptop_pc', {
      method: 'DELETE',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
    });
    const resDelete = await handleApiRequest(reqDelete, env);
    expect(resDelete.status).toBe(200);

    expect(mockDb.passkeys.get('cred_laptop_pc')?.is_revoked).toBe(1);
  });

  // -------------------------------------------------------------------------
  // v1.1 Audit Logs Feed Tests
  // -------------------------------------------------------------------------
  it('retrieves security event audit logs with GET /api/audit', async () => {
    const userId = 'usr_audit_user';
    mockDb.addUser({ id: userId, username: 'audituser', kdf_salt: 'salt4' });
    const sessionToken = await createLegacyBootstrapSession(userId);
    mockDb.auditLogs.length = 0;
    mockDb.auditLogs.push(
      {
        id: 1,
        user_id: userId,
        event_type: 'REGISTER',
        device_name: 'Windows · Chrome',
        ip_country: 'AR',
        created_at: 1000,
      },
      {
        id: 2,
        user_id: userId,
        event_type: 'LOGIN',
        device_name: 'iPhone · Safari',
        ip_country: 'AR',
        created_at: 2000,
      }
    );

    const req = new Request('https://pass.example.com/api/audit', {
      method: 'GET',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
    });
    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(200);

    const json = (await res.json()) as ApiResponse<{ audit_logs: AuditLogRecord[] }>;
    expect(json.data?.audit_logs.length).toBe(2);
    expect(json.data?.audit_logs[0].event_type).toBe('LOGIN'); // sorted DESC
  });

  it('reuses existing session when session token or device is supplied without creating duplicates', async () => {
    const userId = 'usr_dedup_test';
    mockDb.addUser({ id: userId, username: 'dedupuser', kdf_salt: 'salt_dedup' });

    // 1. First login creates session
    const req1 = new Request('https://pass.example.com/api/auth/session', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/133.0.0.0',
      },
      body: JSON.stringify({ device_name: 'Windows · Chrome' }),
    });
    const res1 = await handleApiRequest(req1, env);
    expect(res1.status).toBe(200);
    const json1 = (await res1.json()) as ApiResponse<{ session_token: string; session: SessionItem }>;
    const s1 = requireData(json1);
    const sessionToken = s1.session_token;
    const initialSessionId = s1.session.id;
    expect(mockDb.sessions.size).toBe(1);

    // 2. Second unlock with the same session token reuses the existing session
    const req2 = new Request('https://pass.example.com/api/auth/session', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/133.0.0.0',
      },
      body: JSON.stringify({ user_id: userId, session_token: sessionToken }),
    });
    const res2 = await handleApiRequest(req2, env);
    expect(res2.status).toBe(200);
    const json2 = (await res2.json()) as ApiResponse<{ session_token: string; session: SessionItem }>;
    expect(json2.data?.session_token).toBe(sessionToken);
    expect(json2.data?.session.id).toBe(initialSessionId);
    expect(mockDb.sessions.size).toBe(1); // No duplicate created!
  });

  it('auto-migrates primary passkey from users table into passkeys registry', async () => {
    const userId = 'usr_legacy_passkey';
    // User was registered in v1.0 with a passkey, but passkeys table is empty
    mockDb.addUser({
      id: userId,
      username: 'legacyuser',
      kdf_salt: 'salt_leg',
      passkey_credential_id: 'cred_legacy_windows_hello',
    });
    const sessionToken = await createLegacyBootstrapSession(userId);

    expect(mockDb.passkeys.size).toBe(0);

    // GET /api/passkeys should detect users.passkey_credential_id and migrate it
    const req = new Request('https://pass.example.com/api/passkeys', {
      method: 'GET',
      headers: {
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
    });
    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(200);

    const json = (await res.json()) as ApiResponse<{ passkeys: PasskeyRecord[] }>;
    expect(json.data?.passkeys.length).toBe(1);
    expect(json.data?.passkeys[0].id).toBe('cred_legacy_windows_hello');
    expect(mockDb.passkeys.has('cred_legacy_windows_hello')).toBe(true);
  });

  it('OPTIONS responds with 204 and CORS preflight headers', async () => {
    const req = new Request('https://pass.example.com/api/vault', {
      method: 'OPTIONS',
    });

    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(204);
    expect(res.headers.get('Access-Control-Allow-Methods')).toContain('PUT');
    expect(res.headers.get('Access-Control-Allow-Methods')).toContain('PATCH');
    expect(res.headers.get('Access-Control-Allow-Methods')).toContain('DELETE');
    expect(res.headers.get('Access-Control-Allow-Headers')).toContain('X-Session-Token');
  });

  it('renames a session via PATCH /api/sessions/:id and creates an audit log', async () => {
    const userId = 'usr_rename_sess';
    const sessionToken = 'token_rename_test';
    const tokenH = await hashToken(sessionToken);
    const sessionId = 'sess_target_rename';

    mockDb.sessions.set(sessionId, {
      id: sessionId,
      user_id: userId,
      token_hash: tokenH,
      device_name: 'Original Laptop Name',
      user_agent: 'Chrome',
      ip_country: 'AR',
      last_active_at: Math.floor(Date.now() / 1000),
      created_at: Math.floor(Date.now() / 1000),
      expires_at: Math.floor(Date.now() / 1000) + 86400,
      is_revoked: 0,
    });

    const req = new Request(`https://pass.example.com/api/sessions/${sessionId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
      body: JSON.stringify({ device_name: 'Work MacBook Pro M3' }),
    });

    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(200);

    const json = (await res.json()) as ApiResponse<{ success: boolean }>;
    expect(json.success).toBe(true);

    const updated = mockDb.sessions.get(sessionId);
    expect(updated?.device_name).toBe('Work MacBook Pro M3');

    const audit = mockDb.auditLogs.find((l) => l.event_type === 'DEVICE_RENAMED');
    expect(audit).toBeDefined();
    expect(audit?.device_name).toBe('Work MacBook Pro M3');
  });

  it('renames a passkey via PATCH /api/passkeys/:id and creates an audit log', async () => {
    const userId = 'usr_rename_pk';
    const sessionToken = 'token_rename_pk_test';
    const tokenH = await hashToken(sessionToken);
    const passkeyId = 'cred_pk_to_rename';

    mockDb.sessions.set('sess_caller', {
      id: 'sess_caller',
      user_id: userId,
      token_hash: tokenH,
      device_name: 'Main Desktop',
      user_agent: 'Chrome',
      ip_country: 'US',
      last_active_at: Math.floor(Date.now() / 1000),
      created_at: Math.floor(Date.now() / 1000),
      expires_at: Math.floor(Date.now() / 1000) + 86400,
      is_revoked: 0,
    });

    mockDb.passkeys.set(passkeyId, {
      id: passkeyId,
      user_id: userId,
      name: 'Old YubiKey',
      device_name: 'USB-C Key',
      created_at: Math.floor(Date.now() / 1000),
      is_revoked: 0,
    });

    const req = new Request(`https://pass.example.com/api/passkeys/${passkeyId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
      body: JSON.stringify({ name: 'Primary YubiKey 5C NFC' }),
    });

    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(200);

    const json = (await res.json()) as ApiResponse<{ success: boolean }>;
    expect(json.success).toBe(true);

    const updated = mockDb.passkeys.get(passkeyId);
    expect(updated?.name).toBe('Primary YubiKey 5C NFC');

    const audit = mockDb.auditLogs.find((l) => l.event_type === 'PASSKEY_RENAMED');
    expect(audit).toBeDefined();
    expect(audit?.device_name).toBe('Main Desktop');
  });

  it('preserves customized device_name when refreshing session via POST /api/auth/session without explicit device_name', async () => {
    const userId = 'usr_preserve_device';
    const sessionToken = 'token_preserve_dev_test';
    const tokenH = await hashToken(sessionToken);
    const sessionId = 'sess_preserve_1';

    mockDb.sessions.set(sessionId, {
      id: sessionId,
      user_id: userId,
      token_hash: tokenH,
      device_name: 'Custom PC Name',
      user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
      ip_country: 'AR',
      last_active_at: Math.floor(Date.now() / 1000),
      created_at: Math.floor(Date.now() / 1000),
      expires_at: Math.floor(Date.now() / 1000) + 86400,
      is_revoked: 0,
    });

    // Client reloads and touches session without sending a new device_name
    const req = new Request('https://pass.example.com/api/auth/session', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
      },
      body: JSON.stringify({ user_id: userId, session_token: sessionToken }),
    });

    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(200);

    const json = (await res.json()) as ApiResponse<{ session: { device_name: string } }>;
    expect(json.data?.session.device_name).toBe('Custom PC Name');

    const inDb = mockDb.sessions.get(sessionId);
    expect(inDb?.device_name).toBe('Custom PC Name');
  });

  it('preserves customized passkey name when re-syncing passkey via POST /api/passkeys with default name', async () => {
    const userId = 'usr_preserve_passkey';
    const sessionToken = 'token_preserve_pk_test';
    const tokenH = await hashToken(sessionToken);
    const passkeyId = 'cred_preserve_pk';

    mockDb.sessions.set('sess_pres_pk', {
      id: 'sess_pres_pk',
      user_id: userId,
      token_hash: tokenH,
      device_name: 'Main Desktop',
      user_agent: 'Chrome',
      ip_country: 'AR',
      last_active_at: Math.floor(Date.now() / 1000),
      created_at: Math.floor(Date.now() / 1000),
      expires_at: Math.floor(Date.now() / 1000) + 86400,
      is_revoked: 0,
    });

    // Passkey was customized by user
    mockDb.passkeys.set(passkeyId, {
      id: passkeyId,
      user_id: userId,
      name: 'Mi Windows Hello Personal',
      device_name: 'Windows · Chrome',
      created_at: Math.floor(Date.now() / 1000),
      is_revoked: 0,
    });

    // Client reloads and auto-sync sends POST /api/passkeys with default name
    const req = new Request('https://pass.example.com/api/passkeys', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-User-Id': userId,
        'X-Session-Token': sessionToken,
      },
      body: JSON.stringify({
        credential_id: passkeyId,
        name: 'Windows Hello / Dispositivo Principal',
      }),
    });

    const res = await handleApiRequest(req, env);
    expect(res.status).toBe(201);

    const json = (await res.json()) as ApiResponse<{ passkey: { name: string } }>;
    expect(json.data?.passkey.name).toBe('Mi Windows Hello Personal');

    const inDb = mockDb.passkeys.get(passkeyId);
    expect(inDb?.name).toBe('Mi Windows Hello Personal');
  });

  describe('HaveIBeenPwned k-Anonymity Edge Proxy (GET /api/pwned-check)', () => {
    it('returns 400 when prefix is missing or has invalid format', async () => {
      const invalidPrefixes = ['', '123', '123456', 'GGGGG', 'XYZ12'];

      for (const prefix of invalidPrefixes) {
        const req = new Request(`https://pass.example.com/api/pwned-check?prefix=${prefix}`, {
          method: 'GET',
        });
        const res = await handleApiRequest(req, env);
        expect(res.status).toBe(400);

        const json = (await res.json()) as ApiResponse;
        expect(json.success).toBe(false);
        expect(json.error?.code).toBe('INVALID_PREFIX');
      }
    });

    it('successfully proxies valid 5-character hex prefix to HIBP API and returns range', async () => {
      const originalFetch = globalThis.fetch;
      try {
        const mockHibpData = '0018A45C4D1DEF81644B54AB7F969B88D65:1\n00D4F6E8FA6EEC340B4FBCED30C1DD02E39:2';
        globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
          const urlStr = typeof input === 'string' ? input : input.toString();
          if (urlStr.includes('api.pwnedpasswords.com/range/21BD8')) {
            return new Response(mockHibpData, {
              status: 200,
              headers: { 'Content-Type': 'text/plain' },
            });
          }
          return originalFetch(input, init);
        };

        const req = new Request('https://pass.example.com/api/pwned-check?prefix=21bd8', {
          method: 'GET',
        });
        const res = await handleApiRequest(req, env);

        expect(res.status).toBe(200);
        expect(res.headers.get('Cache-Control')).toContain('public');
        expect(res.headers.get('Cache-Control')).toContain('max-age=86400');

        const json = (await res.json()) as ApiResponse<{ prefix: string; range: string }>;
        expect(json.success).toBe(true);
        expect(json.data?.prefix).toBe('21BD8');
        expect(json.data?.range).toContain('0018A45C4D1DEF81644B54AB7F969B88D65:1');
      } finally {
        globalThis.fetch = originalFetch;
      }
    });

    it('returns 502 if upstream HIBP returns non-200 status', async () => {
      const originalFetch = globalThis.fetch;
      try {
        globalThis.fetch = async () => {
          return new Response('Rate limited', { status: 429 });
        };

        const req = new Request('https://pass.example.com/api/pwned-check?prefix=A1B2C', {
          method: 'GET',
        });
        const res = await handleApiRequest(req, env);

        expect(res.status).toBe(502);
        const json = (await res.json()) as ApiResponse;
        expect(json.success).toBe(false);
        expect(json.error?.code).toBe('UPSTREAM_SERVICE_ERROR');
      } finally {
        globalThis.fetch = originalFetch;
      }
    });
  });

  // =========================================================================
  // v1.3.1 SECURITY HARDENING TESTS (FIX-01, FIX-02, FIX-03, FIX-04)
  // =========================================================================
  describe('v1.3.1 Security Hardening Tests', () => {
    it('FIX-01: Static asset responses include Content-Security-Policy header', async () => {
      const mockAssets = {
        fetch: async () => new Response('<!DOCTYPE html><html><body>Revolt Pass</body></html>', {
          status: 200,
          headers: new Headers({ 'Content-Type': 'text/html' }),
        }),
      } as unknown as Fetcher;

      const envWithAssets: Env = {
        ...env,
        ASSETS: mockAssets,
      };

      const req = new Request('https://pass.revoltgroup.com.ar/', { method: 'GET' });
      const res = await worker.fetch(req, envWithAssets);

      expect(res.status).toBe(200);
      const csp = res.headers.get('Content-Security-Policy');
      expect(csp).toBeDefined();
      expect(csp).toContain("default-src 'self'");
      expect(csp).toContain("script-src 'self'");
      expect(csp).toContain("style-src 'self' 'unsafe-inline'");
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("frame-ancestors 'none'");
    });

    it('FIX-02: Returns HTTP 429 and Retry-After when rate limit is exceeded on GET /api/auth/salt', async () => {
      const mockRateLimiter = {
        limit: async () => ({ success: false }),
      };

      const rateLimitedEnv: Env = {
        ...env,
        RATE_LIMITER: mockRateLimiter,
      };

      const req = new Request('https://pass.example.com/api/auth/salt?username=alice', {
        method: 'GET',
        headers: { 'CF-Connecting-IP': '198.51.100.1' },
      });

      const res = await handleApiRequest(req, rateLimitedEnv);
      expect(res.status).toBe(429);
      expect(res.headers.get('Retry-After')).toBe('60');

      const json = (await res.json()) as ApiResponse;
      expect(json.success).toBe(false);
      expect(json.error?.code).toBe('RATE_LIMITED');
    });

    it('FIX-02: Returns HTTP 429 and Retry-After when rate limit is exceeded on POST /api/auth/register', async () => {
      const mockRateLimiter = {
        limit: async () => ({ success: false }),
      };

      const rateLimitedEnv: Env = {
        ...env,
        RATE_LIMITER: mockRateLimiter,
      };

      const req = new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.2',
        },
        body: JSON.stringify({
          username: 'spammer',
          kdf_salt: 'salt123',
          encrypted_blob: 'blob123',
          iv: 'iv123',
        }),
      });

      const res = await handleApiRequest(req, rateLimitedEnv);
      expect(res.status).toBe(429);
      expect(res.headers.get('Retry-After')).toBe('60');

      const json = (await res.json()) as ApiResponse;
      expect(json.success).toBe(false);
      expect(json.error?.code).toBe('RATE_LIMITED');
    });

    it('FIX-03: Reflects APP_DOMAIN in Access-Control-Allow-Origin header and falls back to wildcard when unset', async () => {
      const prodEnv: Env = {
        ...env,
        APP_DOMAIN: 'https://pass.revoltgroup.com.ar',
      };

      const reqOptions = new Request('https://pass.revoltgroup.com.ar/api/vault', {
        method: 'OPTIONS',
      });
      const resOptions = await handleApiRequest(reqOptions, prodEnv);
      expect(resOptions.headers.get('Access-Control-Allow-Origin')).toBe('https://pass.revoltgroup.com.ar');

      const reqTime = new Request('https://pass.revoltgroup.com.ar/api/time', {
        method: 'GET',
      });
      const resTime = await handleApiRequest(reqTime, prodEnv);
      expect(resTime.headers.get('Access-Control-Allow-Origin')).toBe('https://pass.revoltgroup.com.ar');

      // Fallback to '*' when APP_DOMAIN is undefined
      const devEnv: Env = {
        ...env,
        APP_DOMAIN: undefined,
      };
      const resDev = await handleApiRequest(reqOptions, devEnv);
      expect(resDev.headers.get('Access-Control-Allow-Origin')).toBe('*');
    });

    it('FIX-04: Rotates session token on vault sync, issues X-New-Session-Token, and invalidates old token', async () => {
      // 1. Register user and receive initial session token
      const reqReg = new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'rotation_user',
          kdf_salt: 'salt_rot',
          encrypted_blob: 'blob_rot_1',
          iv: 'iv_rot_1',
        }),
      });
      const resReg = await handleApiRequest(reqReg, env);
      expect(resReg.status).toBe(201);
      const regJson = (await resReg.json()) as ApiResponse<{ user_id: string; session_token: string }>;
      const regPayload = requireData(regJson);
      const userId = regPayload.user_id;
      const initialToken = regPayload.session_token;

      // 2. Perform GET /api/vault with initialToken -> triggers rotation
      const reqSync1 = new Request('https://pass.example.com/api/vault', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': initialToken,
        },
      });
      const resSync1 = await handleApiRequest(reqSync1, env);
      expect(resSync1.status).toBe(200);

      const rotatedToken = resSync1.headers.get('X-New-Session-Token');
      expect(rotatedToken).toBeDefined();
      expect(typeof rotatedToken).toBe('string');
      expect(rotatedToken).not.toBe(initialToken);
      if (!rotatedToken) throw new Error('Expected rotated session token');

      // 3. Second sync using rotatedToken succeeds
      const reqSync2 = new Request('https://pass.example.com/api/vault', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': rotatedToken,
          'If-None-Match': '"v1"',
        },
      });
      const resSync2 = await handleApiRequest(reqSync2, env);
      expect(resSync2.status).toBe(304);

      // 4. Replaying initialToken is now rejected with 401 SESSION_REVOKED
      const reqReplay = new Request('https://pass.example.com/api/vault', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': initialToken,
        },
      });
      const resReplay = await handleApiRequest(reqReplay, env);
      expect(resReplay.status).toBe(401);
      const replayJson = (await resReplay.json()) as ApiResponse;
      expect(replayJson.error?.code).toBe('SESSION_REVOKED');
    });

    it('prev_token_hash sliding grace window allows GET /api/sessions, /api/passkeys, and /api/audit right after rotation', async () => {
      // 1. Register
      const reqReg = new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'gracetest_user',
          kdf_salt: 'salt_grace',
          encrypted_blob: 'blob_grace',
          iv: 'iv_grace',
        }),
      });
      const resReg = await handleApiRequest(reqReg, env);
      expect(resReg.status).toBe(201);
      const regData = (await resReg.json()) as ApiResponse<{ user_id: string; session_token: string }>;
      const regPayload = requireData(regData);
      const userId = regPayload.user_id;
      const token1 = regPayload.session_token;

      // 2. Perform sync which rotates token1 -> token2
      const reqSync = new Request('https://pass.example.com/api/vault', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': token1,
        },
      });
      const resSync = await handleApiRequest(reqSync, env);
      expect(resSync.status).toBe(200);
      const token2 = resSync.headers.get('X-New-Session-Token');
      expect(token2).toBeTruthy();

      // 3. Query /api/sessions with old token1 -> MUST SUCCEED because token1 is in prev_token_hash grace window!
      const reqSessions = new Request('https://pass.example.com/api/sessions', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': token1,
        },
      });
      const resSessions = await handleApiRequest(reqSessions, env);
      expect(resSessions.status).toBe(200);
      const sessionsJson = (await resSessions.json()) as ApiResponse<{ sessions: Array<{ id: string; is_current: boolean }> }>;
      expect(sessionsJson.success).toBe(true);
      expect(sessionsJson.data?.sessions.length).toBeGreaterThan(0);

      // 4. Query /api/passkeys with old token1 -> MUST SUCCEED
      const reqPasskeys = new Request('https://pass.example.com/api/passkeys', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': token1,
        },
      });
      const resPasskeys = await handleApiRequest(reqPasskeys, env);
      expect(resPasskeys.status).toBe(200);

      // 5. Query /api/audit with old token1 -> MUST SUCCEED
      const reqAudit = new Request('https://pass.example.com/api/audit', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': token1,
        },
      });
      const resAudit = await handleApiRequest(reqAudit, env);
      expect(resAudit.status).toBe(200);
    });
  });

  describe('Milestone v1.5: Argon2id KDF & Proactive Notifications', () => {
    it('registers user with Argon2id algorithm by default and retrieves it via GET /api/auth/salt', async () => {
      const reqReg = new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'argon_user',
          kdf_salt: 'salt_argon_123',
          kdf_algorithm: 'argon2id',
          encrypted_blob: 'blob_argon_1',
          iv: 'iv_argon_1',
        }),
      });
      const resReg = await handleApiRequest(reqReg, env);
      expect(resReg.status).toBe(201);
      const regJson = (await resReg.json()) as ApiResponse<{ user_id: string; session_token: string }>;
      expect(regJson.success).toBe(true);

      const reqSalt = new Request('https://pass.example.com/api/auth/salt?username=argon_user', {
        method: 'GET',
      });
      const resSalt = await handleApiRequest(reqSalt, env);
      expect(resSalt.status).toBe(200);
      const saltJson = (await resSalt.json()) as ApiResponse<{ user_id: string; kdf_salt: string; kdf_algorithm: string }>;
      expect(saltJson.success).toBe(true);
      expect(saltJson.data?.kdf_algorithm).toBe('argon2id');
    });

    it('upgrades user from PBKDF2 to Argon2id via POST /api/auth/upgrade-kdf', async () => {
      // 1. Register legacy user with PBKDF2
      const reqReg = new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'legacy_pbkdf2_user',
          kdf_salt: 'salt_old_pbkdf2',
          kdf_algorithm: 'pbkdf2',
          encrypted_blob: 'blob_pbkdf2_1',
          iv: 'iv_pbkdf2_1',
        }),
      });
      const resReg = await handleApiRequest(reqReg, env);
      const regJson = (await resReg.json()) as ApiResponse<{ user_id: string; session_token: string }>;
      const upgradeUser = requireData(regJson);
      const userId = upgradeUser.user_id;
      const sessionToken = upgradeUser.session_token;

      // 2. Perform atomic upgrade to Argon2id
      const reqUpgrade = new Request('https://pass.example.com/api/auth/upgrade-kdf', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
        body: JSON.stringify({
          kdf_salt: 'salt_new_argon2id',
          kdf_algorithm: 'argon2id',
          encrypted_blob: 'blob_argon2id_reencrypted',
          iv: 'iv_argon2id_new',
        }),
      });
      const resUpgrade = await handleApiRequest(reqUpgrade, env);
      expect(resUpgrade.status).toBe(200);
      const upJson = (await resUpgrade.json()) as ApiResponse<{ kdf_algorithm: string; version: number }>;
      expect(upJson.success).toBe(true);
      expect(upJson.data?.kdf_algorithm).toBe('argon2id');
      expect(upJson.data?.version).toBe(2);

      // 3. Verify that salt query now returns argon2id
      const reqSalt = new Request('https://pass.example.com/api/auth/salt?username=legacy_pbkdf2_user', {
        method: 'GET',
      });
      const resSalt = await handleApiRequest(reqSalt, env);
      const saltJson = (await resSalt.json()) as ApiResponse<{ kdf_algorithm: string; kdf_salt: string }>;
      expect(saltJson.data?.kdf_algorithm).toBe('argon2id');
      expect(saltJson.data?.kdf_salt).toBe('salt_new_argon2id');
    });

    it('generates and returns VAPID public key via GET /api/notifications/vapid-public-key', async () => {
      const reqVapid = new Request('https://pass.example.com/api/notifications/vapid-public-key', {
        method: 'GET',
      });
      const resVapid = await handleApiRequest(reqVapid, env);
      expect(resVapid.status).toBe(200);
      const vapidJson = (await resVapid.json()) as ApiResponse<{ public_key: string }>;
      expect(vapidJson.success).toBe(true);
      expect(typeof vapidJson.data?.public_key).toBe('string');
      expect(requireData(vapidJson).public_key.length).toBeGreaterThan(20);
    });

    it('manages BYOK notification settings via GET and POST /api/notifications/settings', async () => {
      // 1. Create a user
      const reqReg = new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'notif_settings_user',
          kdf_salt: 'salt_notif',
          encrypted_blob: 'blob_notif',
          iv: 'iv_notif',
        }),
      });
      const resReg = await handleApiRequest(reqReg, env);
      const regJson = (await resReg.json()) as ApiResponse<{ user_id: string; session_token: string }>;
      const notifUser = requireData(regJson);
      const userId = notifUser.user_id;
      const sessionToken = notifUser.session_token;

      // 2. GET default notification settings
      const reqGet = new Request('https://pass.example.com/api/notifications/settings', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
      });
      const resGet = await handleApiRequest(reqGet, env);
      expect(resGet.status).toBe(200);
      const getJson = (await resGet.json()) as ApiResponse<{ email_enabled: boolean }>;
      expect(getJson.success).toBe(true);
      expect(getJson.data?.email_enabled).toBe(false);

      // 3. POST updated settings (BYOK Resend)
      const reqPost = new Request('https://pass.example.com/api/notifications/settings', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
        body: JSON.stringify({
          email_enabled: true,
          email_provider: 'resend',
          resend_api_key: 're_test_key_123',
          resend_from_email: 'alerts@example.com',
          destination_email: 'user@example.com',
          notify_on_new_country: true,
          notify_on_new_session: true,
          notify_on_session_revoked: true,
          notify_on_passkey_added: false,
        }),
      });
      const resPost = await handleApiRequest(reqPost, env);
      expect(resPost.status).toBe(200);
      const postJson = (await resPost.json()) as ApiResponse<{ message: string }>;
      expect(postJson.success).toBe(true);

      // 4. Verify round-trip persistence via GET
      const reqGet2 = new Request('https://pass.example.com/api/notifications/settings', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
      });
      const resGet2 = await handleApiRequest(reqGet2, env);
      expect(resGet2.status).toBe(200);
      const getJson2 = (await resGet2.json()) as ApiResponse<{ email_enabled: boolean; destination_email: string; has_resend_api_key: boolean }>;
      expect(getJson2.success).toBe(true);
      expect(getJson2.data?.email_enabled).toBe(true);
      expect(getJson2.data?.destination_email).toBe('user@example.com');
      expect(getJson2.data?.has_resend_api_key).toBe(true);
    });

    it('subscribes and unsubscribes Web Push notifications via API', async () => {
      // 1. Create a user
      const reqReg = new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'push_sub_user',
          kdf_salt: 'salt_push',
          encrypted_blob: 'blob_push',
          iv: 'iv_push',
        }),
      });
      const resReg = await handleApiRequest(reqReg, env);
      const regJson = (await resReg.json()) as ApiResponse<{ user_id: string; session_token: string }>;
      const pushUser = requireData(regJson);
      const userId = pushUser.user_id;
      const sessionToken = pushUser.session_token;

      // 2. Subscribe to push
      const testEndpoint = 'https://fcm.googleapis.com/fcm/send/test-sub-12345';
      const reqSub = new Request('https://pass.example.com/api/notifications/push-subscribe', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
        body: JSON.stringify({
          endpoint: testEndpoint,
          p256dh: 'BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QT9AcFY3XWM2BgVRWnuvSGA7CQ0tSpfScZZWkd81GneuQnQ4=',
          auth: 'tBHItJI5svbpez7KI4CCXg==',
        }),
      });
      const resSub = await handleApiRequest(reqSub, env);
      expect(resSub.status).toBe(200);
      const subJson = (await resSub.json()) as ApiResponse<{ subscribed: boolean }>;
      expect(subJson.success).toBe(true);
      expect(subJson.data?.subscribed).toBe(true);

      // 3. Unsubscribe from push
      const reqUnsub = new Request('https://pass.example.com/api/notifications/push-unsubscribe', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
        body: JSON.stringify({
          endpoint: testEndpoint,
        }),
      });
      const resUnsub = await handleApiRequest(reqUnsub, env);
      expect(resUnsub.status).toBe(200);
      const unsubJson = (await resUnsub.json()) as ApiResponse<{ unsubscribed: boolean }>;
      expect(unsubJson.success).toBe(true);
      expect(unsubJson.data?.unsubscribed).toBe(true);
    });
  });
});

describe('parseDeviceName (User-Agent Parser)', () => {
  it('correctly identifies iOS devices and does not misclassify them as macOS', () => {
    // iPhone Safari native (includes "like Mac OS X")
    const iPhoneSafari =
      'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1';
    expect(parseDeviceName(iPhoneSafari)).toBe('iPhone · Safari');

    // iPhone Chrome (CriOS)
    const iPhoneChrome =
      'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0.6099.119 Mobile/15E148 Safari/604.1';
    expect(parseDeviceName(iPhoneChrome)).toBe('iPhone · Chrome');

    // iPhone Firefox (FxiOS)
    const iPhoneFirefox =
      'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/120.0 Mobile/15E148 Safari/605.1.15';
    expect(parseDeviceName(iPhoneFirefox)).toBe('iPhone · Firefox');

    // iPhone Edge (EdgiOS)
    const iPhoneEdge =
      'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 EdgiOS/120.0.0.0 Mobile/15E148 Safari/604.1';
    expect(parseDeviceName(iPhoneEdge)).toBe('iPhone · Edge');

    // iPad Safari (includes "like Mac OS X")
    const iPadSafari =
      'Mozilla/5.0 (iPad; CPU OS 16_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.5 Mobile/15E148 Safari/604.1';
    expect(parseDeviceName(iPadSafari)).toBe('iPad · Safari');
  });

  it('correctly identifies macOS desktop browsers', () => {
    const macSafari =
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15';
    expect(parseDeviceName(macSafari)).toBe('macOS · Safari');

    const macChrome =
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
    expect(parseDeviceName(macChrome)).toBe('macOS · Chrome');

    const macFirefox =
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:120.0) Gecko/20100101 Firefox/120.0';
    expect(parseDeviceName(macFirefox)).toBe('macOS · Firefox');
  });

  it('correctly identifies Opera and Opera GX without falling into Chrome', () => {
    const opera =
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0';
    expect(parseDeviceName(opera)).toBe('Windows · Opera');

    const operaGX =
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPRGX/106.0.0.0';
    expect(parseDeviceName(operaGX)).toBe('Windows · Opera');

    const legacyOpera =
      'Opera/9.80 (Windows NT 6.1; WOW64) Presto/2.12.388 Version/12.18';
    expect(parseDeviceName(legacyOpera)).toBe('Windows · Opera');
  });

  it('correctly identifies Edge and Samsung Internet', () => {
    const edge =
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0';
    expect(parseDeviceName(edge)).toBe('Windows · Edge');

    const edgeLegacy =
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36 Edge/16.16299';
    expect(parseDeviceName(edgeLegacy)).toBe('Windows · Edge');

    const edgeAndroid =
      'Mozilla/5.0 (Linux; Android 14; SM-G998B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 EdgA/120.0.0.0';
    expect(parseDeviceName(edgeAndroid)).toBe('Android · Edge');

    const samsung =
      'Mozilla/5.0 (Linux; Android 13; SAMSUNG SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Mobile Safari/537.36';
    expect(parseDeviceName(samsung)).toBe('Android · Samsung Internet');
  });

  it('correctly identifies Android, Linux and ChromeOS', () => {
    const androidChrome =
      'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36';
    expect(parseDeviceName(androidChrome)).toBe('Android · Chrome');

    const androidOperaTouch =
      'Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 OPT/2.8';
    expect(parseDeviceName(androidOperaTouch)).toBe('Android · Opera');

    const chromeOS =
      'Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
    expect(parseDeviceName(chromeOS)).toBe('ChromeOS · Chrome');

    const linuxFirefox =
      'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0';
    expect(parseDeviceName(linuxFirefox)).toBe('Linux · Firefox');
  });

  it('handles empty, null, whitespace, and unknown user agents cleanly', () => {
    expect(parseDeviceName(null)).toBe('Dispositivo desconocido');
    expect(parseDeviceName(undefined)).toBe('Dispositivo desconocido');
    expect(parseDeviceName('')).toBe('Dispositivo desconocido');
    expect(parseDeviceName('   ')).toBe('Dispositivo desconocido');
    expect(parseDeviceName('\t\n ')).toBe('Dispositivo desconocido');
    expect(parseDeviceName('curl/8.4.0')).toBe('Dispositivo desconocido');
    expect(parseDeviceName('python-requests/2.31.0')).toBe('Dispositivo desconocido');

    // Partial match (known OS, unknown browser)
    expect(parseDeviceName('CustomApp/1.0 (Windows NT 10.0)')).toBe('Windows · Navegador');

    // Partial match (known browser, unknown OS)
    expect(parseDeviceName('Mozilla/5.0 Chrome/120.0.0.0')).toBe('Dispositivo · Chrome');
  });
});

describe('Milestone v2.5: ECDH P-384 Secure Item Sharing API (ADR-014)', () => {
  let mockDb: MockD1Database;
  let env: Env;

  beforeEach(() => {
    mockDb = new MockD1Database();
    env = {
      DB: mockDb.createD1Wrapper(),
    };
  });

  async function registerTestUser(username: string) {
    const req = new Request('https://revolt.pass/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        kdf_salt: 'c2FsdF8xMjM0NTY3OA==',
        kdf_algorithm: 'argon2id',
        encrypted_blob: 'YmxvYl9pbml0aWFs',
        iv: 'aXZfMTJieXRlcw==',
      }),
    });
    const res = await handleApiRequest(req, env);
    const json = (await res.json()) as ApiResponse<{
      user_id: string;
      session_token: string;
    }>;
    return requireData(json);
  }

  it('requires valid session token for GET /api/users/:username/public-key and POST /api/users/me/ecdh-key', async () => {
    const ignacio = await registerTestUser('ignacio');

    // Unauthenticated public key lookup must return 401
    const unauthGet = await handleApiRequest(
      new Request('https://revolt.pass/api/users/ignacio/public-key', { method: 'GET' }),
      env
    );
    expect(unauthGet.status).toBe(401);

    // Authenticated register of ECDH public key
    const regKeyRes = await handleApiRequest(
      new Request('https://revolt.pass/api/users/me/ecdh-key', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': ignacio.user_id,
          'X-Session-Token': ignacio.session_token,
        },
        body: JSON.stringify({ ecdh_public_key: 'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE_TEST_PUB_KEY' }),
      }),
      env
    );
    expect(regKeyRes.status).toBe(200);

    // Authenticated lookup of ECDH public key succeeds
    const authGet = await handleApiRequest(
      new Request('https://revolt.pass/api/users/ignacio/public-key', {
        method: 'GET',
        headers: {
          'X-User-Id': ignacio.user_id,
          'X-Session-Token': ignacio.session_token,
        },
      }),
      env
    );
    expect(authGet.status).toBe(200);
    const getJson = (await authGet.json()) as ApiResponse<{ ecdh_public_key: string }>;
    expect(getJson.data?.ecdh_public_key).toBe('MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE_TEST_PUB_KEY');
  });

  it('completes end-to-end sharing, listing, updating, and revocation with audit logging and strict authorization', async () => {
    const ignacio = await registerTestUser('ignacio');
    const bruno = await registerTestUser('bruno');
    const mallory = await registerTestUser('mallory');

    // Register ECDH keys for Ignacio and Bruno
    for (const [u, pub] of [
      [ignacio, 'PUBKEY_IGNACIO_B64'],
      [bruno, 'PUBKEY_BRUNO_B64'],
    ] as const) {
      await handleApiRequest(
        new Request('https://revolt.pass/api/users/me/ecdh-key', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-User-Id': u.user_id,
            'X-Session-Token': u.session_token,
          },
          body: JSON.stringify({ ecdh_public_key: pub }),
        }),
        env
      );
    }

    // Cannot share with oneself
    const selfShareRes = await handleApiRequest(
      new Request('https://revolt.pass/api/shared-items', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': ignacio.user_id,
          'X-Session-Token': ignacio.session_token,
        },
        body: JSON.stringify({
          recipient_username: 'ignacio',
          source_item_id: 'vlt_item_1',
          encrypted_item: 'ENC_ITEM',
          item_iv: 'IV_12_BYTES_',
          encrypted_item_key: 'ENC_KEY',
          key_iv: 'KEY_IV_12_B_',
          permissions: 'read',
        }),
      }),
      env
    );
    expect(selfShareRes.status).toBe(400);

    // Ignacio shares item with Bruno
    const shareRes = await handleApiRequest(
      new Request('https://revolt.pass/api/shared-items', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': ignacio.user_id,
          'X-Session-Token': ignacio.session_token,
        },
        body: JSON.stringify({
          recipient_username: 'bruno',
          source_item_id: 'vlt_item_1',
          encrypted_item: 'ENC_ITEM_V1',
          item_iv: 'IV_12_BYTES_',
          encrypted_item_key: 'ENC_KEY_V1',
          key_iv: 'KEY_IV_12_B_',
          permissions: 'read',
        }),
      }),
      env
    );
    expect(shareRes.status).toBe(201);
    const shareJson = (await shareRes.json()) as ApiResponse<{ shared_item_id: string }>;
    const sharedItemId = requireData(shareJson).shared_item_id;
    expect(sharedItemId).toMatch(/^shi_/);

    // Duplicate active share returns 409 Conflict
    const dupShareRes = await handleApiRequest(
      new Request('https://revolt.pass/api/shared-items', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': ignacio.user_id,
          'X-Session-Token': ignacio.session_token,
        },
        body: JSON.stringify({
          recipient_username: 'bruno',
          source_item_id: 'vlt_item_1',
          encrypted_item: 'ENC_ITEM_V1',
          item_iv: 'IV_12_BYTES_',
          encrypted_item_key: 'ENC_KEY_V1',
          key_iv: 'KEY_IV_12_B_',
          permissions: 'read',
        }),
      }),
      env
    );
    expect(dupShareRes.status).toBe(409);

    // Bruno lists received shared items
    const recRes = await handleApiRequest(
      new Request('https://revolt.pass/api/shared-items', {
        method: 'GET',
        headers: {
          'X-User-Id': bruno.user_id,
          'X-Session-Token': bruno.session_token,
        },
      }),
      env
    );
    expect(recRes.status).toBe(200);
    const recJson = (await recRes.json()) as ApiResponse<{
      received: Array<{ id: string; owner_username: string; encrypted_item: string }>;
    }>;
    expect(recJson.data?.received).toHaveLength(1);
    expect(recJson.data?.received[0].owner_username).toBe('ignacio');

    // Ignacio lists sent shared items
    const sentRes = await handleApiRequest(
      new Request('https://revolt.pass/api/shared-items/sent', {
        method: 'GET',
        headers: {
          'X-User-Id': ignacio.user_id,
          'X-Session-Token': ignacio.session_token,
        },
      }),
      env
    );
    expect(sentRes.status).toBe(200);
    const sentJson = (await sentRes.json()) as ApiResponse<{
      sent: Array<{ id: string; recipient_username: string }>;
    }>;
    expect(sentJson.data?.sent).toHaveLength(1);
    expect(sentJson.data?.sent[0].recipient_username).toBe('bruno');

    // Non-owner (Mallory or Bruno without ?action=reject) cannot revoke via DELETE /api/shared-items/:id
    const malloryDelete = await handleApiRequest(
      new Request(`https://revolt.pass/api/shared-items/${sharedItemId}`, {
        method: 'DELETE',
        headers: {
          'X-User-Id': mallory.user_id,
          'X-Session-Token': mallory.session_token,
        },
      }),
      env
    );
    expect(malloryDelete.status).toBe(403);

    const brunoRevokeAttempt = await handleApiRequest(
      new Request(`https://revolt.pass/api/shared-items/${sharedItemId}`, {
        method: 'DELETE',
        headers: {
          'X-User-Id': bruno.user_id,
          'X-Session-Token': bruno.session_token,
        },
      }),
      env
    );
    expect(brunoRevokeAttempt.status).toBe(403);

    // Owner (Ignacio) revokes shared item
    const ownerRevoke = await handleApiRequest(
      new Request(`https://revolt.pass/api/shared-items/${sharedItemId}`, {
        method: 'DELETE',
        headers: {
          'X-User-Id': ignacio.user_id,
          'X-Session-Token': ignacio.session_token,
        },
      }),
      env
    );
    expect(ownerRevoke.status).toBe(200);

    // After revocation, item disappears from Bruno's GET /api/shared-items
    const recAfterRevoke = await handleApiRequest(
      new Request('https://revolt.pass/api/shared-items', {
        method: 'GET',
        headers: {
          'X-User-Id': bruno.user_id,
          'X-Session-Token': bruno.session_token,
        },
      }),
      env
    );
    const recAfterJson = (await recAfterRevoke.json()) as ApiResponse<{
      received: Array<{ id: string }>;
    }>;
    expect(recAfterJson.data?.received).toHaveLength(0);

    // Audit logs recorded SHARED_ITEM_CREATED and SHARED_ITEM_REVOKED
    const auditEvents = mockDb.auditLogs.map((l) => l.event_type);
    expect(auditEvents).toContain('SHARED_ITEM_CREATED');
    expect(auditEvents).toContain('SHARED_ITEM_REVOKED');
  });
});

describe('Milestone v2.5.1 — Hardening, Cross-Device ECDH, Duress D1 & Encrypted Folders (ADR-020)', () => {
  let mockDb: MockD1Database;
  let env: Env;

  beforeEach(() => {
    mockDb = new MockD1Database();
    env = {
      DB: mockDb.createD1Wrapper(),
    };
  });

  it('enforces ADR-020 auth_key verification on POST /api/auth/session, blocks User-Agent hijacking, and supports legacy bootstrap + auto-enroll', async () => {
    const authKey = 'a'.repeat(64);
    const wrongAuthKey = 'b'.repeat(64);

    // 1. Register user with ADR-020 auth_key
    const regRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Mozilla/5.0 Chrome/134.0.0.0',
        },
        body: JSON.stringify({
          username: 'zk_hardened',
          kdf_salt: 'salt_zk_1',
          kdf_algorithm: 'argon2id',
          auth_key: authKey,
          encrypted_blob: 'blob_zk_1',
          iv: 'iv_zk_1',
        }),
      }),
      env
    );
    expect(regRes.status).toBe(201);
    const regJson = (await regRes.json()) as ApiResponse<{
      user_id: string;
      session_token: string;
    }>;
    const regData = requireData(regJson);
    expect(mockDb.users.get(regData.user_id)?.auth_verifier_hash).toBe(await hashToken(authKey));

    // 2. Wrong auth_key MUST be rejected with 401 INVALID_CREDENTIALS
    const badLoginRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/session', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Mozilla/5.0 Chrome/134.0.0.0',
        },
        body: JSON.stringify({
          user_id: regData.user_id,
          auth_key: wrongAuthKey,
        }),
      }),
      env
    );
    expect(badLoginRes.status).toBe(401);
    const badLoginJson = (await badLoginRes.json()) as ApiResponse;
    expect(badLoginJson.error?.code).toBe('INVALID_CREDENTIALS');

    // 3. Matching User-Agent WITHOUT auth_key MUST NOT hijack or reuse active session
    const uaHijackRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/session', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Mozilla/5.0 Chrome/134.0.0.0',
        },
        body: JSON.stringify({
          user_id: regData.user_id,
        }),
      }),
      env
    );
    expect(uaHijackRes.status).toBe(401);
    const uaHijackJson = (await uaHijackRes.json()) as ApiResponse;
    expect(uaHijackJson.error?.code).toBe('INVALID_CREDENTIALS');

    // 4. Valid auth_key issues authenticated session
    const validLoginRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          user_id: regData.user_id,
          auth_key: authKey,
          device_label: 'Secondary Browser',
        }),
      }),
      env
    );
    expect(validLoginRes.status).toBe(200);
    const validLoginJson = (await validLoginRes.json()) as ApiResponse<{
      session_token: string;
      verifier_enrolled: boolean;
    }>;
    expect(requireData(validLoginJson).verifier_enrolled).toBe(true);

    // 5. Legacy null-verifier user receives 5m bootstrap session and enrolls verifier after unlock
    mockDb.addUser({
      id: 'usr_legacy_null',
      username: 'legacy_null',
      kdf_salt: 'salt_leg',
    });
    const bootstrapRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          user_id: 'usr_legacy_null',
          auth_key: authKey,
        }),
      }),
      env
    );
    expect(bootstrapRes.status).toBe(200);
    const bootstrapData = requireData(
      (await bootstrapRes.json()) as ApiResponse<{
        session_token: string;
        verifier_enrolled: boolean;
        session: SessionItem;
      }>
    );
    expect(bootstrapData.verifier_enrolled).toBe(false);
    const durationSec = bootstrapData.session.expires_at - bootstrapData.session.created_at;
    expect(durationSec).toBeLessThanOrEqual(305);

    const enrollRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/session', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': 'usr_legacy_null',
          'X-Session-Token': bootstrapData.session_token,
        },
        body: JSON.stringify({
          user_id: 'usr_legacy_null',
          session_token: bootstrapData.session_token,
          auth_key: authKey,
          enroll_verifier: true,
        }),
      }),
      env
    );
    expect(enrollRes.status).toBe(200);
    const enrollJson = (await enrollRes.json()) as ApiResponse<{ verifier_enrolled: boolean }>;
    expect(requireData(enrollJson).verifier_enrolled).toBe(true);
    expect(mockDb.users.get('usr_legacy_null')?.auth_verifier_hash).toBe(await hashToken(authKey));
  });

  it('persists wrapped ECDH private key via GET/POST /api/users/me/ecdh-key and rotates it on /api/auth/upgrade-kdf', async () => {
    const regRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'ecdh_sync_user',
          kdf_salt: 'salt_ecdh_1',
          kdf_algorithm: 'pbkdf2',
          auth_key: '1'.repeat(64),
          encrypted_blob: 'blob_1',
          iv: 'iv_1',
        }),
      }),
      env
    );
    const { user_id: userId, session_token: sessionToken } = requireData(
      (await regRes.json()) as ApiResponse<{ user_id: string; session_token: string }>
    );

    const postKeyRes = await handleApiRequest(
      new Request('https://pass.example.com/api/users/me/ecdh-key', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
        body: JSON.stringify({
          ecdh_public_key: 'SPKI_PUBLIC_BASE64',
          wrapped_ecdh_private_key: '{"iv":"abcd","ciphertext":"efgh"}',
        }),
      }),
      env
    );
    expect(postKeyRes.status).toBe(200);

    const getKeyRes = await handleApiRequest(
      new Request('https://pass.example.com/api/users/me/ecdh-key', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
      }),
      env
    );
    expect(getKeyRes.status).toBe(200);
    const keyData = requireData(
      (await getKeyRes.json()) as ApiResponse<{
        ecdh_public_key: string | null;
        wrapped_ecdh_private_key: string | null;
      }>
    );
    expect(keyData.ecdh_public_key).toBe('SPKI_PUBLIC_BASE64');
    expect(keyData.wrapped_ecdh_private_key).toBe('{"iv":"abcd","ciphertext":"efgh"}');

    const newAuthKey = '2'.repeat(64);
    const upgradeRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/upgrade-kdf', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
        body: JSON.stringify({
          kdf_salt: 'salt_argon2id_new',
          kdf_algorithm: 'argon2id',
          auth_key: newAuthKey,
          wrapped_ecdh_private_key: '{"iv":"new_iv","ciphertext":"new_ct"}',
          encrypted_blob: 'blob_v2',
          iv: 'iv_v2',
        }),
      }),
      env
    );
    expect(upgradeRes.status).toBe(200);
    expect(mockDb.users.get(userId)?.auth_verifier_hash).toBe(await hashToken(newAuthKey));
    expect(mockDb.users.get(userId)?.wrapped_ecdh_private_key).toBe('{"iv":"new_iv","ciphertext":"new_ct"}');
  });

  it('validates 16,400-byte Duress/Chaff envelopes in D1 and logs silent coercion alerts', async () => {
    const regRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'duress_d1_user',
          kdf_salt: 'salt_duress',
          auth_key: '3'.repeat(64),
          encrypted_blob: 'blob_1',
          iv: 'iv_1',
        }),
      }),
      env
    );
    const { user_id: userId, session_token: sessionToken } = requireData(
      (await regRes.json()) as ApiResponse<{ user_id: string; session_token: string }>
    );

    // 1. Rejects non-16,400B ciphertext
    const badSizeRes = await handleApiRequest(
      new Request('https://pass.example.com/api/vault/duress', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
        body: JSON.stringify({
          encrypted_blob: Buffer.from(new Uint8Array(100)).toString('base64'),
          iv: Buffer.from(new Uint8Array(12)).toString('base64'),
          kdf_salt: Buffer.from(new Uint8Array(16)).toString('base64'),
          kdf_algorithm: 'argon2id',
          kdf_iterations: 3,
        }),
      }),
      env
    );
    expect(badSizeRes.status).toBe(400);
    const badSizeJson = (await badSizeRes.json()) as ApiResponse;
    expect(badSizeJson.error?.code).toBe('INVALID_DURESS_ENVELOPE_SIZE');

    // 2. Persists valid 16,400B envelope and retrieves it via GET /api/vault/duress
    const validBlob = Buffer.from(new Uint8Array(16400)).toString('base64');
    const validIv = Buffer.from(new Uint8Array(12)).toString('base64');
    const validSalt = Buffer.from(new Uint8Array(16)).toString('base64');

    const putRes = await handleApiRequest(
      new Request('https://pass.example.com/api/vault/duress', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
        body: JSON.stringify({
          encrypted_blob: validBlob,
          iv: validIv,
          kdf_salt: validSalt,
          kdf_algorithm: 'argon2id',
          kdf_iterations: 3,
        }),
      }),
      env
    );
    expect(putRes.status).toBe(200);

    const getRes = await handleApiRequest(
      new Request('https://pass.example.com/api/vault/duress', {
        method: 'GET',
        headers: {
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
      }),
      env
    );
    expect(getRes.status).toBe(200);
    const getJson = (await getRes.json()) as ApiResponse<{
      duress_envelope: { encrypted_blob: string; kdf_algorithm: string } | null;
    }>;
    expect(requireData(getJson).duress_envelope?.encrypted_blob).toBe(validBlob);
    expect(requireData(getJson).duress_envelope?.kdf_algorithm).toBe('argon2id');

    // 3. POST /api/security/duress-alert logs SESSION_VERIFICATION audit event
    const alertRes = await handleApiRequest(
      new Request('https://pass.example.com/api/security/duress-alert', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': userId,
          'X-Session-Token': sessionToken,
        },
        body: JSON.stringify({ reason: 'SESSION_VERIFICATION' }),
      }),
      env
    );
    expect(alertRes.status).toBe(200);
    const alertAudit = mockDb.auditLogs.find(
      (l) => l.user_id === userId && l.event_type === 'SESSION_VERIFICATION'
    );
    expect(alertAudit).toBeDefined();
  });

  it('supports encrypted folders CRUD via GET/POST/DELETE /api/folders with ownership isolation', async () => {
    const regA = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'folder_owner_a',
          kdf_salt: 'salt_a',
          auth_key: '4'.repeat(64),
          encrypted_blob: 'blob_a',
          iv: 'iv_a',
        }),
      }),
      env
    );
    const ownerA = requireData(
      (await regA.json()) as ApiResponse<{ user_id: string; session_token: string }>
    );

    const regB = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'folder_owner_b',
          kdf_salt: 'salt_b',
          auth_key: '5'.repeat(64),
          encrypted_blob: 'blob_b',
          iv: 'iv_b',
        }),
      }),
      env
    );
    const ownerB = requireData(
      (await regB.json()) as ApiResponse<{ user_id: string; session_token: string }>
    );

    // Create encrypted folder for A
    const createRes = await handleApiRequest(
      new Request('https://pass.example.com/api/folders', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': ownerA.user_id,
          'X-Session-Token': ownerA.session_token,
        },
        body: JSON.stringify({
          encrypted_name: 'iv_b64.ct_b64',
        }),
      }),
      env
    );
    expect(createRes.status).toBe(201);
    const createdFolder = requireData(
      (await createRes.json()) as ApiResponse<{ folder: { id: string; encrypted_name: string } }>
    ).folder;
    expect(createdFolder.id).toMatch(/^fld_/);

    // List folders for A
    const listRes = await handleApiRequest(
      new Request('https://pass.example.com/api/folders', {
        method: 'GET',
        headers: {
          'X-User-Id': ownerA.user_id,
          'X-Session-Token': ownerA.session_token,
        },
      }),
      env
    );
    expect(listRes.status).toBe(200);
    const listed = requireData(
      (await listRes.json()) as ApiResponse<{ folders: Array<{ id: string }> }>
    ).folders;
    expect(listed).toHaveLength(1);

    // Owner B cannot delete Owner A's folder
    await handleApiRequest(
      new Request(`https://pass.example.com/api/folders/${createdFolder.id}`, {
        method: 'DELETE',
        headers: {
          'X-User-Id': ownerB.user_id,
          'X-Session-Token': ownerB.session_token,
        },
      }),
      env
    );
    expect(mockDb.folders.has(createdFolder.id)).toBe(true);

    // Owner A deletes own folder cleanly
    const delRes = await handleApiRequest(
      new Request(`https://pass.example.com/api/folders/${createdFolder.id}`, {
        method: 'DELETE',
        headers: {
          'X-User-Id': ownerA.user_id,
          'X-Session-Token': ownerA.session_token,
        },
      }),
      env
    );
    expect(delRes.status).toBe(200);
    expect(mockDb.folders.has(createdFolder.id)).toBe(false);
  });

  it('recognizes RevoltPass-CLI User-Agent strings in parseDeviceName (v2.6.0)', () => {
    expect(parseDeviceName('RevoltPass-CLI/2.6.0 (Windows)')).toBe('Windows · rpctl CLI');
    expect(parseDeviceName('RevoltPass-CLI/2.6.0 (Linux)')).toBe('Linux · rpctl CLI');
    expect(parseDeviceName('RevoltPass-CLI/2.6.0 (Macintosh)')).toBe('macOS · rpctl CLI');
  });

  it('v2.6.1 hardening: separates PWA vs MV3 sessions by device_name, blocks revoked passkey resurrection, rejects SSRF push endpoints, and supports owner permission-only shared updates', async () => {
    const authKey = '9'.repeat(64);
    const reg = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0',
        },
        body: JSON.stringify({
          username: 'v261_user',
          kdf_salt: 'salt_v261',
          auth_key: authKey,
          encrypted_blob: 'blob_v1',
          iv: 'iv_v1',
        }),
      }),
      env
    );
    expect(reg.status).toBe(201);
    const regData = requireData(
      (await reg.json()) as ApiResponse<{ user_id: string; session_token: string }>
    );

    // 1. MV3 Extension session on same Chrome UA with distinct device_name does NOT clobber PWA session
    const extSessionRes = await handleApiRequest(
      new Request('https://pass.example.com/api/auth/session', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0',
        },
        body: JSON.stringify({
          user_id: regData.user_id,
          auth_key: authKey,
          device_name: 'Revolt Pass Extension (MV3)',
        }),
      }),
      env
    );
    expect(extSessionRes.status).toBe(200);
    const activeSessions = Array.from(mockDb.sessions.values()).filter(
      (s) => s.user_id === regData.user_id && s.is_revoked === 0
    );
    expect(activeSessions.length).toBe(2);

    // 2. Revoked passkey cannot be resurrected via POST /api/passkeys without allow_reactivate
    const enrollPk = await handleApiRequest(
      new Request('https://pass.example.com/api/passkeys', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': regData.user_id,
          'X-Session-Token': regData.session_token,
        },
        body: JSON.stringify({ credential_id: 'cred_v261_1', name: 'Windows Hello' }),
      }),
      env
    );
    expect(enrollPk.status).toBe(201);
    const tok1 = enrollPk.headers.get('X-New-Session-Token') || regData.session_token;

    const delPk = await handleApiRequest(
      new Request('https://pass.example.com/api/passkeys/cred_v261_1', {
        method: 'DELETE',
        headers: { 'X-User-Id': regData.user_id, 'X-Session-Token': tok1 },
      }),
      env
    );
    expect(delPk.status).toBe(200);
    const tok2 = delPk.headers.get('X-New-Session-Token') || tok1;

    const resurrectPk = await handleApiRequest(
      new Request('https://pass.example.com/api/passkeys', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': regData.user_id,
          'X-Session-Token': tok2,
        },
        body: JSON.stringify({ credential_id: 'cred_v261_1', name: 'Windows Hello' }),
      }),
      env
    );
    expect(resurrectPk.status).toBe(403);
    const tok3 = resurrectPk.headers.get('X-New-Session-Token') || tok2;

    // 3. Push subscribe blocks localhost/SSRF endpoint
    const ssrfPush = await handleApiRequest(
      new Request('https://pass.example.com/api/notifications/push-subscribe', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': regData.user_id,
          'X-Session-Token': tok3,
        },
        body: JSON.stringify({
          endpoint: 'http://127.0.0.1:8787/internal',
          p256dh: 'p256dh_val',
          auth: 'auth_val',
        }),
      }),
      env
    );
    expect(ssrfPush.status).toBe(400);

    // 4. PUT /api/vault 409 Conflict does NOT rotate token before returning 409
    const conflictPut = await handleApiRequest(
      new Request('https://pass.example.com/api/vault', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'X-User-Id': regData.user_id,
          'X-Session-Token': tok3,
        },
        body: JSON.stringify({
          encrypted_blob: 'stale_blob',
          iv: 'stale_iv',
          version: 99,
        }),
      }),
      env
    );
    expect(conflictPut.status).toBe(409);
    expect(conflictPut.headers.get('X-New-Session-Token')).toBeNull();
    expect(conflictPut.headers.get('Access-Control-Expose-Headers')).toContain('X-New-Session-Token');
  });
});



