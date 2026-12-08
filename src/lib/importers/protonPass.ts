import { sanitizeBase32, isValidBase32 } from '../crypto/base32';
import { parseCsv } from './csv';
import { parseOtpAuthUri } from './otpauthList';
import type { ImportedAccount, ImportResult } from './types';

interface ProtonPassJsonItem {
  name?: string;
  totpUri?: string;
  data?: {
    metadata?: {
      name?: string;
      note?: string;
    };
    content?: {
      username?: string;
      password?: string;
      urls?: string[];
      totpUri?: string;
      totp?: string;
    };
  };
}

interface ProtonPassJsonPayload {
  items?: ProtonPassJsonItem[];
}

function attachProtonLogin(
  acc: ImportedAccount,
  opts: { username?: string; password?: string; urls?: string[]; notes?: string }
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
        urls: opts.urls && opts.urls.length > 0 ? opts.urls : undefined,
        totp_seed: acc.secret || undefined,
      },
      created_at: now,
      updated_at: now,
    },
  };
}

/**
 * Parses Proton Pass exports (JSON or CSV).
 */
export function parseProtonPassExport(content: string): ImportResult {
  const trimmed = content.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return parseProtonPassJson(trimmed);
  }
  return parseProtonPassCsv(trimmed);
}

function parseProtonPassJson(jsonContent: string): ImportResult {
  const warnings: string[] = [];
  const accounts: ImportedAccount[] = [];

  let parsed: ProtonPassJsonPayload | ProtonPassJsonItem[];
  try {
    parsed = JSON.parse(jsonContent) as ProtonPassJsonPayload | ProtonPassJsonItem[];
  } catch {
    return {
      platform: 'proton_pass',
      platformLabel: 'Proton Pass',
      accounts: [],
      warnings: ['El archivo no es un JSON válido'],
    };
  }

  const items: ProtonPassJsonItem[] = Array.isArray(parsed) ? parsed : parsed.items || [];

  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const name = item.name || item.data?.metadata?.name || 'Proton Pass';
    const username = item.data?.content?.username || '';
    const password = item.data?.content?.password || '';
    const urls = item.data?.content?.urls;
    const notes = item.data?.metadata?.note || undefined;
    const totpUri = item.data?.content?.totpUri || item.totpUri || item.data?.content?.totp;

    if (!totpUri || typeof totpUri !== 'string') {
      if (password) {
        const baseAcc: ImportedAccount = {
          name: username || name,
          issuer: name,
          secret: '',
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'proton_pass',
        };
        accounts.push(attachProtonLogin(baseAcc, { username, password, urls, notes }));
      }
      continue;
    }

    const trimmedUri = totpUri.trim();
    if (trimmedUri.startsWith('otpauth://')) {
      const parsedUri = parseOtpAuthUri(trimmedUri, 'proton_pass');
      if (parsedUri) {
        if (!parsedUri.issuer || parsedUri.issuer === 'TOTP') {
          parsedUri.issuer = name;
        }
        if (username && parsedUri.name === 'Cuenta TOTP') {
          parsedUri.name = username;
        }
        accounts.push(attachProtonLogin(parsedUri, { username, password, urls, notes }));
      }
    } else {
      const sanitized = sanitizeBase32(trimmedUri);
      if (isValidBase32(sanitized)) {
        const baseAcc: ImportedAccount = {
          name: username || name,
          issuer: name,
          secret: sanitized,
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'proton_pass',
        };
        accounts.push(attachProtonLogin(baseAcc, { username, password, urls, notes }));
      }
    }
  }

  if (accounts.length === 0 && warnings.length === 0) {
    warnings.push('No se encontraron credenciales 2FA/TOTP en el archivo de Proton Pass.');
  }

  return {
    platform: 'proton_pass',
    platformLabel: 'Proton Pass',
    accounts,
    warnings,
  };
}

function parseProtonPassCsv(csvContent: string): ImportResult {
  const warnings: string[] = [];
  const accounts: ImportedAccount[] = [];

  const rows = parseCsv(csvContent);
  if (rows.length === 0) {
    return {
      platform: 'proton_pass',
      platformLabel: 'Proton Pass',
      accounts: [],
      warnings: ['No se pudieron leer registros del CSV de Proton Pass'],
    };
  }

  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    const totpVal = row['totp'] || row['2fa'] || row['otp'];
    const name = row['name'] || 'Proton Pass';
    const username = row['username'] || '';
    const password = row['password'] || '';
    const url = row['url'] || '';
    const notes = row['note'] || row['notes'] || undefined;

    if (!totpVal) {
      if (password) {
        const baseAcc: ImportedAccount = {
          name: username || name,
          issuer: name,
          secret: '',
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'proton_pass',
        };
        accounts.push(
          attachProtonLogin(baseAcc, {
            username,
            password,
            urls: url ? [url] : undefined,
            notes,
          })
        );
      }
      continue;
    }

    if (totpVal.startsWith('otpauth://')) {
      const parsed = parseOtpAuthUri(totpVal, 'proton_pass');
      if (parsed) {
        if (!parsed.issuer || parsed.issuer === 'TOTP') {
          parsed.issuer = name;
        }
        if (username && parsed.name === 'Cuenta TOTP') {
          parsed.name = username;
        }
        accounts.push(
          attachProtonLogin(parsed, {
            username,
            password,
            urls: url ? [url] : undefined,
            notes,
          })
        );
      }
    } else {
      const sanitized = sanitizeBase32(totpVal);
      if (isValidBase32(sanitized)) {
        const baseAcc: ImportedAccount = {
          name: username || name,
          issuer: name,
          secret: sanitized,
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'proton_pass',
        };
        accounts.push(
          attachProtonLogin(baseAcc, {
            username,
            password,
            urls: url ? [url] : undefined,
            notes,
          })
        );
      }
    }
  }

  return {
    platform: 'proton_pass',
    platformLabel: 'Proton Pass',
    accounts,
    warnings,
  };
}
