import type { VaultItem } from '../../types/vault';
import { itemToOtpAuthUri, getEffectiveTotpSecret } from './otpauthExport';

function escapeCsvCell(val: string): string {
  if (val.includes(',') || val.includes('"') || val.includes('\n') || val.includes('\r')) {
    return `"${val.replace(/"/g, '""')}"`;
  }
  return val;
}

/**
 * Exports active vault items to a Bitwarden-compatible CSV (supporting login, totp, and secure notes).
 */
export function exportVaultToBitwardenCsv(items: VaultItem[]): string {
  const headers = [
    'folder',
    'favorite',
    'type',
    'name',
    'notes',
    'fields',
    'reprompt',
    'login_uri',
    'login_username',
    'login_password',
    'login_totp',
  ];

  const rows = [headers.join(',')];
  const activeItems = items.filter((item) => !item.deleted_at);

  for (const item of activeItems) {
    const itemType = item.type || 'totp';

    if (itemType === 'note') {
      const noteText = item.note_data?.content_markdown || item.notes || '';
      const row = [
        escapeCsvCell(''), // folder
        escapeCsvCell(item.pinned ? '1' : '0'), // favorite
        escapeCsvCell('note'), // type
        escapeCsvCell(item.issuer || item.note_data?.title || 'Nota Segura'), // name
        escapeCsvCell(noteText), // notes
        escapeCsvCell(''), // fields
        escapeCsvCell('0'), // reprompt
        escapeCsvCell(''), // login_uri
        escapeCsvCell(''), // login_username
        escapeCsvCell(''), // login_password
        escapeCsvCell(''), // login_totp
      ];
      rows.push(row.join(','));
      continue;
    }

    const secret = getEffectiveTotpSecret(item);
    const otpUri = secret.length > 0 ? itemToOtpAuthUri(item) : '';
    const loginUri = item.login_data?.urls?.[0] || '';
    const loginUsername = item.login_data?.username || item.account || '';
    const loginPassword = item.login_data?.password || '';

    const row = [
      escapeCsvCell(''), // folder
      escapeCsvCell(item.pinned ? '1' : '0'), // favorite
      escapeCsvCell('login'), // type
      escapeCsvCell(item.issuer || '2FA'), // name
      escapeCsvCell(item.notes || ''), // notes
      escapeCsvCell(''), // fields
      escapeCsvCell('0'), // reprompt
      escapeCsvCell(loginUri), // login_uri
      escapeCsvCell(loginUsername), // login_username
      escapeCsvCell(loginPassword), // login_password
      escapeCsvCell(otpUri), // login_totp
    ];
    rows.push(row.join(','));
  }

  return rows.join('\r\n');
}
