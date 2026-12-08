import { sanitizeBase32, isValidBase32 } from '../crypto/base32';
import { parseCsv } from './csv';
import { parseOtpAuthUri } from './otpauthList';
import type { ImportedAccount, ImportResult } from './types';

interface OnePasswordField {
  type?: string;
  t?: string;
  designation?: string;
  id?: string;
  n?: string;
  value?: string;
  v?: string;
}

interface OnePasswordJsonItem {
  title?: string;
  username?: string;
  password?: string;
  overview?: {
    title?: string;
    subtitle?: string;
    url?: string;
  };
  fields?: OnePasswordField[];
  details?: {
    notesPlain?: string;
    sections?: Array<{
      fields?: OnePasswordField[];
    }>;
  };
}

interface OnePasswordJsonPayload {
  accounts?: OnePasswordJsonItem[];
  items?: OnePasswordJsonItem[];
}

function attachOnePasswordLogin(
  acc: ImportedAccount,
  opts: { username?: string; password?: string; url?: string; notes?: string }
): ImportedAccount {
  if (!opts.password) return acc;
  const now = Date.now();
  return {
    ...acc,
    notes: opts.notes || acc.notes,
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
 * Parses 1Password export (CSV or 1PUX JSON format).
 */
export function parseOnePasswordExport(content: string): ImportResult {
  const trimmed = content.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return parseOnePasswordJson(trimmed);
  }
  return parseOnePasswordCsv(trimmed);
}

function parseOnePasswordCsv(csvContent: string): ImportResult {
  const warnings: string[] = [];
  const accounts: ImportedAccount[] = [];

  const rows = parseCsv(csvContent);
  if (rows.length === 0) {
    return {
      platform: '1password',
      platformLabel: '1Password',
      accounts: [],
      warnings: ['No se pudieron leer registros del archivo CSV de 1Password'],
    };
  }

  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    // Look for OTP column in various 1Password header conventions
    const otpKey = Object.keys(row).find(
      (k) => k.includes('one-time') || k === 'otp' || k.includes('totp')
    );
    const otpVal = otpKey ? row[otpKey] : '';
    const title = row['title'] || row['name'] || '1Password';
    const username = row['username'] || '';
    const password = row['password'] || '';
    const url = row['website'] || row['url'] || '';
    const notes = row['notes'] || undefined;

    if (!otpVal) {
      if (password) {
        const baseAcc: ImportedAccount = {
          name: username || title,
          issuer: title,
          secret: '',
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: '1password',
        };
        accounts.push(attachOnePasswordLogin(baseAcc, { username, password, url, notes }));
      }
      continue;
    }

    if (otpVal.startsWith('otpauth://')) {
      const parsed = parseOtpAuthUri(otpVal, '1password');
      if (parsed) {
        if (!parsed.issuer || parsed.issuer === 'TOTP') {
          parsed.issuer = title;
        }
        if (username && parsed.name === 'Cuenta TOTP') {
          parsed.name = username;
        }
        accounts.push(attachOnePasswordLogin(parsed, { username, password, url, notes }));
      } else {
        warnings.push(`Elemento "${title}": enlace OTP corrupto.`);
      }
    } else {
      const sanitized = sanitizeBase32(otpVal);
      if (isValidBase32(sanitized)) {
        const baseAcc: ImportedAccount = {
          name: username || title,
          issuer: title,
          secret: sanitized,
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: '1password',
        };
        accounts.push(attachOnePasswordLogin(baseAcc, { username, password, url, notes }));
      } else {
        warnings.push(`Elemento "${title}": clave secreta Base32 no válida.`);
      }
    }
  }

  if (accounts.length === 0 && warnings.length === 0) {
    warnings.push('No se encontraron contraseñas de un solo uso (OTP) en este CSV de 1Password.');
  }

  return {
    platform: '1password',
    platformLabel: '1Password',
    accounts,
    warnings,
  };
}

function parseOnePasswordJson(jsonContent: string): ImportResult {
  const warnings: string[] = [];
  const accounts: ImportedAccount[] = [];

  let parsed: OnePasswordJsonPayload | OnePasswordJsonItem[];
  try {
    parsed = JSON.parse(jsonContent) as OnePasswordJsonPayload | OnePasswordJsonItem[];
  } catch {
    return {
      platform: '1password',
      platformLabel: '1Password',
      accounts: [],
      warnings: ['El archivo no es un JSON válido'],
    };
  }

  const items: OnePasswordJsonItem[] = Array.isArray(parsed)
    ? parsed
    : parsed.accounts || parsed.items || [];

  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const title = item.title || item.overview?.title || '1Password';
    const username = item.overview?.subtitle || item.username || '';

    // Search in details.sections.fields or fields
    const fields: OnePasswordField[] = [];
    if (Array.isArray(item.fields)) fields.push(...item.fields);
    if (Array.isArray(item.details?.sections)) {
      for (const sec of item.details.sections) {
        if (Array.isArray(sec.fields)) fields.push(...sec.fields);
      }
    }

    for (const f of fields) {
      const isOtp =
        f.type === 'OTP' ||
        f.t === 'OTP' ||
        (f.designation === 'username' ? false : f.id?.includes('totp') || f.n?.includes('totp'));

      const val = String(f.value || f.v || '').trim();
      if (isOtp && val) {
        if (val.startsWith('otpauth://')) {
          const parsedUri = parseOtpAuthUri(val, '1password');
          if (parsedUri) {
            if (!parsedUri.issuer || parsedUri.issuer === 'TOTP') {
              parsedUri.issuer = title;
            }
            accounts.push(parsedUri);
          }
        } else {
          const sanitized = sanitizeBase32(val);
          if (isValidBase32(sanitized)) {
            accounts.push({
              name: username || title,
              issuer: title,
              secret: sanitized,
              type: 'totp',
              algorithm: 'SHA1',
              digits: 6,
              period: 30,
              platform: '1password',
            });
          }
        }
      }
    }
  }

  return {
    platform: '1password',
    platformLabel: '1Password',
    accounts,
    warnings,
  };
}
