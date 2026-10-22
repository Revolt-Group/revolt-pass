import { sanitizeBase32, isValidBase32 } from '../crypto/base32';
import { parseCsv } from './csv';
import { parseOtpAuthUri } from './otpauthList';
import type { ImportedAccount, ImportResult } from './types';

interface BitwardenJsonItem {
  id?: string;
  type?: number; // 1 = Login, 2 = Secure Note, 3 = Card, 4 = Identity
  name?: string;
  notes?: string | null;
  favorite?: boolean;
  login?: {
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    uris?: Array<{ uri?: string | null }>;
  };
}

interface BitwardenJsonPayload {
  encrypted?: boolean;
  items?: BitwardenJsonItem[];
}

/**
 * Parses Bitwarden export (either JSON or CSV).
 */
export function parseBitwardenExport(content: string): ImportResult {
  const trimmed = content.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return parseBitwardenJson(trimmed);
  }
  return parseBitwardenCsv(trimmed);
}

function attachLoginOriginalItem(
  acc: ImportedAccount,
  opts: {
    username?: string;
    password?: string;
    urls?: string[];
    notes?: string;
    pinned?: boolean;
  }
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
      algorithm: acc.algorithm === 'SHA256' ? 'SHA256' : 'SHA1',
      notes: opts.notes || acc.notes,
      pinned: opts.pinned ?? acc.pinned,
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

function parseBitwardenJson(jsonContent: string): ImportResult {
  const warnings: string[] = [];
  const accounts: ImportedAccount[] = [];

  let parsed: BitwardenJsonPayload;
  try {
    parsed = JSON.parse(jsonContent) as BitwardenJsonPayload;
  } catch {
    return {
      platform: 'bitwarden',
      platformLabel: 'Bitwarden',
      accounts: [],
      warnings: ['El archivo no es un JSON válido'],
    };
  }

  if (parsed.encrypted === true) {
    return {
      platform: 'bitwarden',
      platformLabel: 'Bitwarden',
      accounts: [],
      warnings: [
        'Este archivo de Bitwarden está cifrado. En la bóveda web o app de Bitwarden, exporta seleccionando formato "JSON (sin cifrar)" para importarlo en Revolt Pass.',
      ],
    };
  }

  const items: BitwardenJsonItem[] = parsed.items || [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const itemName = item?.name || 'Bitwarden';
    const username = item?.login?.username || '';
    const password = item?.login?.password || '';
    const urls = (item?.login?.uris || [])
      .map((u) => u?.uri || '')
      .filter((u): u is string => Boolean(u));
    const notes = item?.notes || undefined;
    const pinned = Boolean(item?.favorite);

    // Secure Note (type === 2)
    if (item?.type === 2 && notes) {
      const now = Date.now();
      accounts.push({
        name: 'Nota Segura',
        issuer: itemName,
        secret: '',
        type: 'totp',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        platform: 'bitwarden',
        notes,
        pinned,
        originalVaultItem: {
          id: crypto.randomUUID(),
          type: 'note',
          issuer: itemName,
          account: 'Nota Segura',
          secret: '',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          notes,
          pinned,
          note_data: {
            title: itemName,
            content_markdown: notes,
          },
          created_at: now,
          updated_at: now,
        },
      });
      continue;
    }

    const totpField = item?.login?.totp;
    if (!totpField || typeof totpField !== 'string' || !totpField.trim()) {
      // Import as Login if password is present
      if (password) {
        const baseAcc: ImportedAccount = {
          name: username || itemName,
          issuer: itemName,
          secret: '',
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'bitwarden',
        };
        accounts.push(attachLoginOriginalItem(baseAcc, { username, password, urls, notes, pinned }));
      }
      continue;
    }

    const trimmedTotp = totpField.trim();
    if (trimmedTotp.startsWith('otpauth://')) {
      const parsedUri = parseOtpAuthUri(trimmedTotp, 'bitwarden');
      if (parsedUri) {
        if (!parsedUri.issuer || parsedUri.issuer === 'TOTP') {
          parsedUri.issuer = itemName;
        }
        if (item.name && parsedUri.name === 'Cuenta TOTP') {
          parsedUri.name = username || item.name;
        }
        accounts.push(
          attachLoginOriginalItem(parsedUri, { username, password, urls, notes, pinned })
        );
      } else {
        warnings.push(`Elemento "${itemName}": URI otpauth corrupto.`);
      }
    } else {
      // Raw secret string
      const sanitized = sanitizeBase32(trimmedTotp);
      if (isValidBase32(sanitized)) {
        const baseAcc: ImportedAccount = {
          name: username || itemName || 'Cuenta Bitwarden',
          issuer: itemName,
          secret: sanitized,
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'bitwarden',
        };
        accounts.push(attachLoginOriginalItem(baseAcc, { username, password, urls, notes, pinned }));
      } else {
        warnings.push(`Elemento "${itemName}": clave secreta Base32 no válida.`);
      }
    }
  }

  if (accounts.length === 0 && warnings.length === 0) {
    warnings.push('No se encontraron registros con códigos 2FA/TOTP o credenciales en esta exportación de Bitwarden.');
  }

  return {
    platform: 'bitwarden',
    platformLabel: 'Bitwarden',
    accounts,
    warnings,
  };
}

function parseBitwardenCsv(csvContent: string): ImportResult {
  const warnings: string[] = [];
  const accounts: ImportedAccount[] = [];

  const rows = parseCsv(csvContent);
  if (rows.length === 0) {
    return {
      platform: 'bitwarden',
      platformLabel: 'Bitwarden',
      accounts: [],
      warnings: ['No se pudieron leer filas del archivo CSV'],
    };
  }

  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    const rowType = (row['type'] || '').toLowerCase();
    const name = row['name'] || 'Cuenta Bitwarden';
    const username = row['login_username'] || '';
    const password = row['login_password'] || '';
    const loginUri = row['login_uri'] || '';
    const notes = row['notes'] || undefined;
    const pinned = row['favorite'] === '1' || row['favorite'] === 'true';
    const totpField = row['login_totp'] || row['totp'];

    if (rowType === 'note' && notes) {
      const now = Date.now();
      accounts.push({
        name: 'Nota Segura',
        issuer: name,
        secret: '',
        type: 'totp',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        platform: 'bitwarden',
        notes,
        pinned,
        originalVaultItem: {
          id: crypto.randomUUID(),
          type: 'note',
          issuer: name,
          account: 'Nota Segura',
          secret: '',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          notes,
          pinned,
          note_data: {
            title: name,
            content_markdown: notes,
          },
          created_at: now,
          updated_at: now,
        },
      });
      continue;
    }

    if (!totpField) {
      if (password) {
        const baseAcc: ImportedAccount = {
          name: username || name,
          issuer: name,
          secret: '',
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'bitwarden',
        };
        accounts.push(
          attachLoginOriginalItem(baseAcc, {
            username,
            password,
            urls: loginUri ? [loginUri] : undefined,
            notes,
            pinned,
          })
        );
      }
      continue;
    }

    if (totpField.startsWith('otpauth://')) {
      const parsedUri = parseOtpAuthUri(totpField, 'bitwarden');
      if (parsedUri) {
        if (!parsedUri.issuer || parsedUri.issuer === 'TOTP') {
          parsedUri.issuer = name;
        }
        if (username && parsedUri.name === 'Cuenta TOTP') {
          parsedUri.name = username;
        }
        accounts.push(
          attachLoginOriginalItem(parsedUri, {
            username,
            password,
            urls: loginUri ? [loginUri] : undefined,
            notes,
            pinned,
          })
        );
      } else {
        warnings.push(`Fila "${name}": URI otpauth corrupto.`);
      }
    } else {
      const sanitized = sanitizeBase32(totpField);
      if (isValidBase32(sanitized)) {
        const baseAcc: ImportedAccount = {
          name: username || name,
          issuer: name,
          secret: sanitized,
          type: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          platform: 'bitwarden',
        };
        accounts.push(
          attachLoginOriginalItem(baseAcc, {
            username,
            password,
            urls: loginUri ? [loginUri] : undefined,
            notes,
            pinned,
          })
        );
      } else {
        warnings.push(`Fila "${name}": secreto 2FA inválido.`);
      }
    }
  }

  if (accounts.length === 0 && warnings.length === 0) {
    warnings.push('No se encontraron elementos con códigos 2FA/TOTP en el CSV de Bitwarden.');
  }

  return {
    platform: 'bitwarden',
    platformLabel: 'Bitwarden',
    accounts,
    warnings,
  };
}
