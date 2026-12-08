import { sanitizeBase32, isValidBase32 } from '../crypto/base32';
import { parseCsv } from './csv';
import { parseOtpAuthUri } from './otpauthList';
import type { ImportedAccount, ImportResult } from './types';

function attachLastPassLogin(
  acc: ImportedAccount,
  opts: { username?: string; password?: string; url?: string; notes?: string; pinned?: boolean }
): ImportedAccount {
  if (!opts.password) return acc;
  const now = Date.now();
  return {
    ...acc,
    notes: opts.notes || acc.notes,
    pinned: opts.pinned ?? acc.pinned,
    originalVaultItem: {
      id: crypto.randomUUID(),
      type: 'login',
      issuer: acc.issuer,
      account: opts.username || acc.name,
      secret: acc.secret,
      digits: acc.digits === 8 ? 8 : 6,
      period: acc.period || 30,
      algorithm: acc.algorithm === 'SHA256' ? 'SHA256' : acc.algorithm === 'SHA512' ? 'SHA512' : 'SHA1',
      notes: opts.notes || acc.notes,
      pinned: opts.pinned ?? acc.pinned,
      login_data: {
        username: opts.username || acc.name,
        password: opts.password,
        urls: opts.url ? [opts.url] : undefined,
        totp_seed: acc.secret || undefined,
      },
      created_at: now,
      updated_at: now,
    },
  };
}

/**
 * Parses LastPass CSV export looking for TOTP secrets in extra/notes fields or login credentials.
 */
export function parseLastPassExport(csvContent: string): ImportResult {
  const warnings: string[] = [];
  const accounts: ImportedAccount[] = [];

  const rows = parseCsv(csvContent);
  if (rows.length === 0) {
    return {
      platform: 'lastpass',
      platformLabel: 'LastPass',
      accounts: [],
      warnings: ['No se pudieron leer registros del CSV de LastPass'],
    };
  }

  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    const extra = row['extra'] || row['notes'] || '';
    const name = row['name'] || 'LastPass';
    const username = row['username'] || '';
    const password = row['password'] || '';
    const url = row['url'] || '';
    const pinned = row['fav'] === '1';

    // LastPass format often includes: "otp:otpauth://totp/..." or "otp:JBSWY3DPEHPK3PXP" or "totp:..."
    const match = extra
      ? extra.match(/(?:otp|totp):\s*(otpauth:\/\/[^\s\r\n]+|[A-Za-z2-7=]{16,})/i)
      : null;

    if (!match) {
      if (password) {
        const baseAcc: ImportedAccount = {
          name: username || name,
          issuer: name,
          secret: '',
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'lastpass',
        };
        accounts.push(
          attachLastPassLogin(baseAcc, {
            username,
            password,
            url: url && url !== 'http://sn' ? url : undefined,
            notes: extra || undefined,
            pinned,
          })
        );
      }
      continue;
    }

    const matchedSecretOrUri = match[1].trim();

    if (matchedSecretOrUri.startsWith('otpauth://')) {
      const parsedUri = parseOtpAuthUri(matchedSecretOrUri, 'lastpass');
      if (parsedUri) {
        if (!parsedUri.issuer || parsedUri.issuer === 'TOTP') {
          parsedUri.issuer = name;
        }
        if (username && parsedUri.name === 'Cuenta TOTP') {
          parsedUri.name = username;
        }
        accounts.push(
          attachLastPassLogin(parsedUri, {
            username,
            password,
            url: url && url !== 'http://sn' ? url : undefined,
            notes: extra || undefined,
            pinned,
          })
        );
      }
    } else {
      const sanitized = sanitizeBase32(matchedSecretOrUri);
      if (isValidBase32(sanitized)) {
        const baseAcc: ImportedAccount = {
          name: username || name,
          issuer: name,
          secret: sanitized,
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'lastpass',
        };
        accounts.push(
          attachLastPassLogin(baseAcc, {
            username,
            password,
            url: url && url !== 'http://sn' ? url : undefined,
            notes: extra || undefined,
            pinned,
          })
        );
      }
    }
  }

  if (accounts.length === 0 && warnings.length === 0) {
    warnings.push('No se encontraron secretos OTP/2FA en el campo extra del CSV de LastPass.');
  }

  return {
    platform: 'lastpass',
    platformLabel: 'LastPass',
    accounts,
    warnings,
  };
}
