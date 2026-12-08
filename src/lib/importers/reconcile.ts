import type { VaultItem, TotpAlgorithm } from '../../types/vault';
import type {
  ImportedAccount,
  ReconcileItemDiff,
  ReconciliationSummary,
  ReconciliationStrategy,
} from './types';

function normalize(s: string | undefined): string {
  return (s || '').trim().toLowerCase().replace(/\s+/g, ' ');
}

function isSamePolymorphicPayload(existing: VaultItem, imported: ImportedAccount): boolean {
  const orig = imported.originalVaultItem;
  const itemType = orig?.type || 'totp';

  if ((existing.type || 'totp') !== itemType) return false;

  switch (itemType) {
    case 'login': {
      const exLogin = existing.login_data;
      const imLogin = orig?.login_data;
      if (!exLogin || !imLogin) return false;
      return (
        normalize(exLogin.username) === normalize(imLogin.username) &&
        (exLogin.password || '') === (imLogin.password || '') &&
        (exLogin.totp_seed || '').replace(/\s+/g, '') ===
          (imLogin.totp_seed || '').replace(/\s+/g, '')
      );
    }
    case 'card': {
      const exCard = existing.card_data;
      const imCard = orig?.card_data;
      if (!exCard || !imCard) return false;
      return (
        (exCard.card_number || '').replace(/\s+/g, '') ===
          (imCard.card_number || '').replace(/\s+/g, '') &&
        (exCard.exp_month || '') === (imCard.exp_month || '') &&
        (exCard.exp_year || '') === (imCard.exp_year || '')
      );
    }
    case 'note': {
      const exNote = existing.note_data;
      const imNote = orig?.note_data;
      if (!exNote || !imNote) return false;
      return (exNote.content_markdown || '') === (imNote.content_markdown || '');
    }
    case 'server_key': {
      const exSrv = existing.server_key_data;
      const imSrv = orig?.server_key_data;
      if (!exSrv || !imSrv) return false;
      return (
        normalize(exSrv.host) === normalize(imSrv.host) &&
        (exSrv.private_key || '') === (imSrv.private_key || '') &&
        (exSrv.api_token || '') === (imSrv.api_token || '')
      );
    }
    case 'identity': {
      const exId = existing.identity_data;
      const imId = orig?.identity_data;
      if (!exId || !imId) return false;
      return (
        normalize(exId.id_number) === normalize(imId.id_number) &&
        normalize(exId.passport_number) === normalize(imId.passport_number) &&
        normalize(exId.email) === normalize(imId.email)
      );
    }
    default:
      return false;
  }
}

/**
 * Analyzes incoming accounts vs existing vault items, computing diff status for each.
 */
export function analyzeReconciliation(
  existingVault: VaultItem[],
  importedAccounts: ImportedAccount[]
): ReconciliationSummary {
  const diffs: ReconcileItemDiff[] = [];
  let newCount = 0;
  let duplicateCount = 0;
  let conflictCount = 0;

  const activeVault = existingVault.filter((item) => !item.deleted_at);

  for (const imported of importedAccounts) {
    const importedType = imported.originalVaultItem?.type || 'totp';
    const importedSecret = (imported.secret || '').replace(/\s+/g, '');

    // 1. Exact match -> duplicate
    // For TOTP items (or items with a non-empty secret), match on non-empty secret + same item type.
    // For non-TOTP polymorphic items, match on issuer + account + identical polymorphic payload.
    const exactMatch = activeVault.find((item) => {
      const existingType = item.type || 'totp';
      if (existingType !== importedType) return false;

      if (importedSecret.length > 0) {
        const existingSecret = (item.secret || '').replace(/\s+/g, '');
        return existingSecret.length > 0 && existingSecret === importedSecret;
      }

      if (
        normalize(item.issuer) === normalize(imported.issuer) &&
        normalize(item.account) === normalize(imported.name)
      ) {
        return isSamePolymorphicPayload(item, imported);
      }

      return false;
    });

    if (exactMatch) {
      diffs.push({
        account: imported,
        status: 'duplicate',
        existingItem: exactMatch,
      });
      duplicateCount++;
      continue;
    }

    // 2. Issuer + Account match (within the same item type) with different secret/payload -> conflict
    const nameMatch = activeVault.find(
      (item) =>
        (item.type || 'totp') === importedType &&
        normalize(item.issuer) === normalize(imported.issuer) &&
        normalize(item.account) === normalize(imported.name)
    );

    if (nameMatch) {
      diffs.push({
        account: imported,
        status: 'conflict',
        existingItem: nameMatch,
      });
      conflictCount++;
      continue;
    }

    // 3. New account
    diffs.push({
      account: imported,
      status: 'new',
    });
    newCount++;
  }

  return {
    diffs,
    totalParsed: importedAccounts.length,
    newCount,
    duplicateCount,
    conflictCount,
  };
}

/**
 * Applies the reconciliation strategy and produces a merged VaultItem array.
 */
export function applyReconciliation(
  existingVault: VaultItem[],
  summary: ReconciliationSummary,
  strategy: ReconciliationStrategy
): VaultItem[] {
  const result = [...existingVault];
  const now = Date.now();

  function convertToVaultItem(
    acc: ImportedAccount,
    overrideId?: string,
    nameSuffix?: string
  ): VaultItem {
    const algorithm: TotpAlgorithm =
      acc.algorithm === 'SHA256'
        ? 'SHA256'
        : acc.algorithm === 'SHA512'
        ? 'SHA512'
        : 'SHA1';
    const digits: 6 | 8 = acc.digits === 8 ? 8 : 6;
    const orig = acc.originalVaultItem;
    const targetId = overrideId || orig?.id || crypto.randomUUID();
    const idAlreadyExists = !overrideId && result.some((r) => r.id === targetId);

    return {
      ...(orig
        ? {
            name: orig.name,
            login_data: orig.login_data,
            card_data: orig.card_data,
            note_data: orig.note_data,
            server_key_data: orig.server_key_data,
            identity_data: orig.identity_data,
            folder_id: orig.folder_id,
            deleted_at: orig.deleted_at,
            encrypted_key: orig.encrypted_key,
          }
        : {}),
      id: idAlreadyExists ? crypto.randomUUID() : targetId,
      type: orig?.type || 'totp',
      issuer: acc.issuer,
      account: nameSuffix ? `${acc.name} ${nameSuffix}` : acc.name,
      secret: acc.secret,
      digits,
      period: acc.period || 30,
      algorithm,
      pinned: acc.pinned ?? orig?.pinned,
      recovery_codes: acc.recovery_codes ?? orig?.recovery_codes,
      notes: acc.notes ?? orig?.notes,
      tags: acc.tags ?? orig?.tags,
      icon_url: acc.icon_url ?? orig?.icon_url,
      created_at: orig?.created_at || now,
      updated_at: now,
    };
  }

  for (const diff of summary.diffs) {
    if (diff.status === 'new') {
      result.push(convertToVaultItem(diff.account));
    } else if (diff.status === 'duplicate') {
      const existing = diff.existingItem;
      if (strategy === 'overwrite' && existing) {
        const index = result.findIndex((i) => i.id === existing.id);
        if (index !== -1) {
          const orig = diff.account.originalVaultItem;
          result[index] = {
            ...existing,
            issuer: diff.account.issuer || existing.issuer,
            account: diff.account.name || existing.account,
            recovery_codes: diff.account.recovery_codes ?? existing.recovery_codes,
            notes: diff.account.notes ?? existing.notes,
            tags: diff.account.tags ?? existing.tags,
            pinned: diff.account.pinned ?? existing.pinned,
            icon_url: diff.account.icon_url ?? existing.icon_url,
            login_data: orig?.login_data ?? existing.login_data,
            card_data: orig?.card_data ?? existing.card_data,
            note_data: orig?.note_data ?? existing.note_data,
            server_key_data: orig?.server_key_data ?? existing.server_key_data,
            identity_data: orig?.identity_data ?? existing.identity_data,
            folder_id: orig?.folder_id ?? existing.folder_id,
            encrypted_key: orig?.encrypted_key ?? existing.encrypted_key,
            updated_at: now,
          };
        }
      } else if (strategy === 'keep_both') {
        result.push(convertToVaultItem(diff.account, crypto.randomUUID(), '(Duplicado)'));
      } else if (strategy === 'keep_existing' && existing) {
        // If existing item has no recovery codes but imported item has them, enrich existing
        if (
          diff.account.recovery_codes &&
          diff.account.recovery_codes.length > 0 &&
          (!existing.recovery_codes || existing.recovery_codes.length === 0)
        ) {
          const index = result.findIndex((i) => i.id === existing.id);
          if (index !== -1) {
            result[index] = {
              ...result[index],
              recovery_codes: diff.account.recovery_codes,
              updated_at: now,
            };
          }
        }
      }
    } else if (diff.status === 'conflict') {
      const existing = diff.existingItem;
      if (strategy === 'overwrite' && existing) {
        const index = result.findIndex((i) => i.id === existing.id);
        if (index !== -1) {
          result[index] = convertToVaultItem(diff.account, existing.id);
        }
      } else if (strategy === 'keep_both') {
        result.push(convertToVaultItem(diff.account, crypto.randomUUID(), '(Importado)'));
      }
      // 'keep_existing' does nothing (skips)
    }
  }

  return result;
}
