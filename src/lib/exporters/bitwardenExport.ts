import type { Folder, VaultItem } from '../../types/vault';
import { itemToOtpAuthUri, getEffectiveTotpSecret } from './otpauthExport';

function escapeCsvCell(val: string): string {
  if (val.includes(',') || val.includes('"') || val.includes('\n') || val.includes('\r')) {
    return `"${val.replace(/"/g, '""')}"`;
  }
  return val;
}

function serializeBitwardenFields(item: VaultItem): string {
  const fields = item.login_data?.custom_fields || [];
  if (fields.length === 0) return '';
  return fields
    .filter((f) => f.name || f.value)
    .map((f) => `${f.name}: ${f.value}`)
    .join('\n');
}

function serializeStructuredItemNotes(item: VaultItem): string {
  const lines: string[] = [];
  const itemType = item.type || 'totp';

  if (itemType === 'card' && item.card_data) {
    const c = item.card_data;
    lines.push('[Payment Card]');
    if (c.cardholder_name) lines.push(`Cardholder: ${c.cardholder_name}`);
    if (c.brand) lines.push(`Brand: ${c.brand}`);
    if (c.card_number) lines.push(`Number: ${c.card_number}`);
    if (c.exp_month || c.exp_year) lines.push(`Expires: ${c.exp_month || ''}/${c.exp_year || ''}`);
    if (c.cvv) lines.push(`CVV: ${c.cvv}`);
    if (c.pin) lines.push(`PIN: ${c.pin}`);
    if (c.zip_code) lines.push(`ZIP: ${c.zip_code}`);
  } else if (itemType === 'server_key' && item.server_key_data) {
    const s = item.server_key_data;
    lines.push('[SSH / API Key]');
    if (s.host) lines.push(`Host: ${s.host}${s.port ? `:${s.port}` : ''}`);
    if (s.username) lines.push(`Username: ${s.username}`);
    if (s.api_token) lines.push(`API Token: ${s.api_token}`);
    if (s.passphrase) lines.push(`Passphrase: ${s.passphrase}`);
    if (s.public_key) lines.push(`Public Key: ${s.public_key}`);
    if (s.private_key) lines.push(`Private Key:\n${s.private_key}`);
  } else if (itemType === 'identity' && item.identity_data) {
    const id = item.identity_data;
    lines.push('[Identity]');
    if (id.first_name || id.last_name) lines.push(`Name: ${[id.first_name, id.last_name].filter(Boolean).join(' ')}`);
    if (id.id_number) lines.push(`ID Number: ${id.id_number}`);
    if (id.passport_number) lines.push(`Passport: ${id.passport_number}`);
    if (id.license_number) lines.push(`License: ${id.license_number}`);
    if (id.birthdate) lines.push(`Birthdate: ${id.birthdate}`);
    if (id.email) lines.push(`Email: ${id.email}`);
    if (id.phone) lines.push(`Phone: ${id.phone}`);
    if (id.address) lines.push(`Address: ${id.address}`);
  }

  if (item.notes) {
    if (lines.length > 0) lines.push('');
    lines.push(item.notes);
  }
  return lines.join('\n');
}

/**
 * Exports active vault items to a Bitwarden-compatible CSV (preserving folders,
 * custom fields, extra URLs, and structured secure notes for card/server_key/identity).
 */
export function exportVaultToBitwardenCsv(items: VaultItem[], folders: Folder[] = []): string {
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

  const folderNameById = new Map(folders.map((f) => [f.id, f.name]));
  const rows = [headers.join(',')];
  const activeItems = items.filter((item) => !item.deleted_at);

  for (const item of activeItems) {
    const itemType = item.type || 'totp';
    const folderName = item.folder_id ? folderNameById.get(item.folder_id) || '' : '';

    if (itemType === 'note' || itemType === 'card' || itemType === 'server_key' || itemType === 'identity') {
      const noteText =
        itemType === 'note'
          ? item.note_data?.content_markdown || item.notes || ''
          : serializeStructuredItemNotes(item);
      const row = [
        escapeCsvCell(folderName),
        escapeCsvCell(item.pinned ? '1' : '0'),
        escapeCsvCell('note'),
        escapeCsvCell(item.issuer || item.note_data?.title || 'Nota Segura'),
        escapeCsvCell(noteText),
        escapeCsvCell(''),
        escapeCsvCell('0'),
        escapeCsvCell(''),
        escapeCsvCell(''),
        escapeCsvCell(''),
        escapeCsvCell(''),
      ];
      rows.push(row.join(','));
      continue;
    }

    const secret = getEffectiveTotpSecret(item);
    const otpUri = secret.length > 0 ? itemToOtpAuthUri(item) : '';
    const urls = (item.login_data?.urls || []).filter(Boolean);
    const loginUri = urls[0] || '';
    const extraUrlsNote = urls.length > 1 ? `Additional URLs:\n${urls.slice(1).join('\n')}` : '';
    const combinedNotes = [item.notes || '', extraUrlsNote].filter(Boolean).join('\n\n');
    const loginUsername = item.login_data?.username || item.account || '';
    const loginPassword = item.login_data?.password || '';
    const customFields = serializeBitwardenFields(item);

    const row = [
      escapeCsvCell(folderName),
      escapeCsvCell(item.pinned ? '1' : '0'),
      escapeCsvCell('login'),
      escapeCsvCell(item.issuer || '2FA'),
      escapeCsvCell(combinedNotes),
      escapeCsvCell(customFields),
      escapeCsvCell('0'),
      escapeCsvCell(loginUri),
      escapeCsvCell(loginUsername),
      escapeCsvCell(loginPassword),
      escapeCsvCell(otpUri),
    ];
    rows.push(row.join(','));
  }

  return rows.join('\r\n');
}
