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
  fields?: Array<{ name?: string | null; value?: string | null; type?: number }>;
  login?: {
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    uris?: Array<{ uri?: string | null }>;
  };
  card?: {
    cardholderName?: string | null;
    number?: string | null;
    brand?: string | null;
    expMonth?: string | null;
    expYear?: string | null;
    code?: string | null;
  };
  identity?: {
    firstName?: string | null;
    lastName?: string | null;
    email?: string | null;
    phone?: string | null;
    address1?: string | null;
    passportNumber?: string | null;
    licenseNumber?: string | null;
    ssn?: string | null;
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
    customFields?: Array<{ id: string; name: string; value: string; is_secret?: boolean }>;
  }
): ImportedAccount {
  const hasLoginMaterial = Boolean(
    opts.password || (opts.urls && opts.urls.length > 0) || (opts.customFields && opts.customFields.length > 0)
  );
  if (!hasLoginMaterial) return acc;
  const now = Date.now();
  const resolvedAlgorithm =
    acc.algorithm === 'SHA256'
      ? 'SHA256'
      : acc.algorithm === 'SHA512'
      ? 'SHA512'
      : 'SHA1';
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
      algorithm: resolvedAlgorithm,
      notes: opts.notes || acc.notes,
      pinned: opts.pinned ?? acc.pinned,
      login_data: {
        username: opts.username || acc.name,
        password: opts.password || '',
        urls: opts.urls && opts.urls.length > 0 ? opts.urls : undefined,
        totp_seed: acc.secret || undefined,
        custom_fields: opts.customFields && opts.customFields.length > 0 ? opts.customFields : undefined,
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
    const customFields = (item?.fields || [])
      .filter((f) => f?.name || f?.value)
      .map((f) => ({
        id: crypto.randomUUID(),
        name: f.name || '',
        value: f.value || '',
        is_secret: f.type === 1,
      }));

    // Card (type === 3)
    if (item?.type === 3 && item.card) {
      const now = Date.now();
      const brandRaw = (item.card.brand || '').toLowerCase();
      const brand: 'visa' | 'mastercard' | 'amex' | 'discover' | 'other' =
        brandRaw.includes('visa')
          ? 'visa'
          : brandRaw.includes('master')
          ? 'mastercard'
          : brandRaw.includes('amex') || brandRaw.includes('american')
          ? 'amex'
          : brandRaw.includes('discover')
          ? 'discover'
          : 'other';
      accounts.push({
        name: item.card.cardholderName || itemName,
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
          type: 'card',
          issuer: itemName,
          account: item.card.cardholderName || itemName,
          secret: '',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          notes,
          pinned,
          card_data: {
            cardholder_name: item.card.cardholderName || undefined,
            card_number: item.card.number || undefined,
            brand,
            exp_month: item.card.expMonth || undefined,
            exp_year: item.card.expYear || undefined,
            cvv: item.card.code || undefined,
          },
          created_at: now,
          updated_at: now,
        },
      });
      continue;
    }

    // Identity (type === 4)
    if (item?.type === 4 && item.identity) {
      const now = Date.now();
      const fullName = [item.identity.firstName, item.identity.lastName].filter(Boolean).join(' ');
      accounts.push({
        name: item.identity.email || fullName || itemName,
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
          type: 'identity',
          issuer: itemName,
          account: item.identity.email || fullName || itemName,
          secret: '',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          notes,
          pinned,
          identity_data: {
            first_name: item.identity.firstName || undefined,
            last_name: item.identity.lastName || undefined,
            id_number: item.identity.ssn || undefined,
            passport_number: item.identity.passportNumber || undefined,
            license_number: item.identity.licenseNumber || undefined,
            email: item.identity.email || undefined,
            phone: item.identity.phone || undefined,
            address: item.identity.address1 || undefined,
          },
          created_at: now,
          updated_at: now,
        },
      });
      continue;
    }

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
      // Import as Login if password, username, or URLs are present
      if (password || username || urls.length > 0) {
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
        accounts.push(
          attachLoginOriginalItem(baseAcc, {
            username,
            password,
            urls,
            notes,
            pinned,
            customFields,
          })
        );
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
