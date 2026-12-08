import type { VaultItem } from '../../types/vault';
import { sanitizeBase32 } from '../crypto/base32';

/**
 * Extracts the canonical Base32 TOTP secret from a VaultItem (either top-level secret or login_data.totp_seed).
 */
export function getEffectiveTotpSecret(item: VaultItem): string {
  return sanitizeBase32(item.secret || item.login_data?.totp_seed || '');
}

/**
 * Builds an otpauth:// URI for a single vault item.
 */
export function itemToOtpAuthUri(item: VaultItem): string {
  const secret = getEffectiveTotpSecret(item);
  const accountLabel = item.account || item.login_data?.username || '';
  const label = `${encodeURIComponent(item.issuer)}:${encodeURIComponent(accountLabel)}`;
  const params = new URLSearchParams({
    secret,
    issuer: item.issuer,
    algorithm: item.algorithm || 'SHA1',
    digits: String(item.digits || 6),
    period: String(item.period || 30),
  });

  return `otpauth://totp/${label}?${params.toString()}`;
}

/**
 * Exports active TOTP-capable vault items as a newline-separated list of otpauth:// URIs.
 */
export function exportVaultToOtpAuthList(items: VaultItem[]): string {
  const validItems = items.filter(
    (item) => !item.deleted_at && getEffectiveTotpSecret(item).length > 0
  );

  const lines = [
    '# Revolt Pass - Exportación Abierta de Tokens 2FA (otpauth://)',
    `# Fecha: ${new Date().toISOString()}`,
    `# Total de cuentas: ${validItems.length}`,
    '',
    ...validItems.map(itemToOtpAuthUri),
  ];

  return lines.join('\n');
}
