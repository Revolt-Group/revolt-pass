import type { VaultItem } from '../../types/vault';
import { getEffectiveTotpSecret } from './otpauthExport';

export interface AegisExportFormat {
  version: number;
  header: {
    slots: null;
    params: null;
  };
  db: {
    version: 1;
    entries: Array<{
      type: string;
      uuid: string;
      name: string;
      issuer: string;
      note?: string;
      favorite?: boolean;
      info: {
        secret: string;
        algo: string;
        digits: number;
        period: number;
      };
    }>;
  };
}

/**
 * Exports active TOTP-capable vault items to an unencrypted JSON format fully compatible with Aegis Authenticator.
 */
export function exportVaultToAegis(items: VaultItem[]): string {
  const validItems = items.filter(
    (item) => !item.deleted_at && getEffectiveTotpSecret(item).length > 0
  );

  const aegisDoc: AegisExportFormat = {
    version: 1,
    header: {
      slots: null,
      params: null,
    },
    db: {
      version: 1,
      entries: validItems.map((item) => ({
        type: 'totp',
        uuid: item.id,
        name: item.account || item.login_data?.username || '',
        issuer: item.issuer,
        note: item.notes || '',
        favorite: !!item.pinned,
        info: {
          secret: getEffectiveTotpSecret(item),
          algo: item.algorithm || 'SHA1',
          digits: item.digits || 6,
          period: item.period || 30,
        },
      })),
    },
  };

  return JSON.stringify(aegisDoc, null, 2);
}
