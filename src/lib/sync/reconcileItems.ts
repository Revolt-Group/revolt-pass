/**
 * Pure Vault Item Merging, Deduplication & 3-Way Reconciliation Engine.
 * Runtime-agnostic (zero browser/IndexedDB or Node.js dependencies) so it can be
 * shared cleanly across the PWA, MV3 Extension, and `rpctl` CLI.
 */

import { sanitizeBase32 } from '../crypto/base32.ts';
import type { VaultItem, RecoveryCode } from '../../types/vault.ts';

/**
 * Merges two copies of the same account (e.g. from different devices or backup import).
 * Retains recovery codes, notes, tags, pinned status, and newest modification timestamp.
 */
export function mergeTwoVaultItems(a: VaultItem, b: VaultItem): VaultItem {
  const aTime = a.updated_at || 0;
  const bTime = b.updated_at || 0;
  const primary = aTime >= bTime ? a : b;
  const secondary = aTime >= bTime ? b : a;

  // When merging two versions of the exact same item ID with strictly different timestamps,
  // treat the newer revision (`primary`) as authoritative for mutable scalar/list fields
  // so unpinning, clearing notes/folder, removing tags, or deleting recovery codes sticks.
  const isSameEntityNewerEdit = a.id === b.id && aTime !== bTime;

  if (isSameEntityNewerEdit) {
    return {
      ...primary,
      recovery_codes:
        primary.recovery_codes !== undefined ? primary.recovery_codes : secondary.recovery_codes,
      encrypted_key: primary.encrypted_key ?? secondary.encrypted_key,
      created_at: Math.min(primary.created_at || Date.now(), secondary.created_at || Date.now()),
      updated_at: Math.max(aTime, bTime),
    };
  }

  // Cross-ID duplicate merge (e.g. import or independent creation across devices):
  // Union recovery codes & tags and preserve non-empty metadata from either side.
  let mergedCodes = primary.recovery_codes;
  if (!mergedCodes || mergedCodes.length === 0) {
    mergedCodes = secondary.recovery_codes;
  } else if (secondary.recovery_codes && secondary.recovery_codes.length > 0) {
    const codeMap = new Map<string, RecoveryCode>();
    for (const c of secondary.recovery_codes) {
      if (c?.code) codeMap.set(c.code.trim().toUpperCase(), c);
    }
    for (const c of mergedCodes) {
      if (c?.code) codeMap.set(c.code.trim().toUpperCase(), c);
    }
    mergedCodes = Array.from(codeMap.values());
  }

  // Merge tags
  const tagsSet = new Set<string>();
  if (primary.tags) primary.tags.forEach((t) => tagsSet.add(t));
  if (secondary.tags) secondary.tags.forEach((t) => tagsSet.add(t));
  const tags = tagsSet.size > 0 ? Array.from(tagsSet) : undefined;

  // Keep ID of the item that has recovery codes if one does and the other doesn't
  const idToKeep =
    primary.recovery_codes && primary.recovery_codes.length > 0
      ? primary.id
      : secondary.recovery_codes && secondary.recovery_codes.length > 0
      ? secondary.id
      : primary.id;

  return {
    ...primary,
    id: idToKeep,
    recovery_codes: mergedCodes,
    notes: primary.notes || secondary.notes,
    tags,
    pinned: primary.pinned || secondary.pinned,
    icon_url: primary.icon_url || secondary.icon_url,
    folder_id: primary.folder_id ?? secondary.folder_id,
    encrypted_key: primary.encrypted_key ?? secondary.encrypted_key,
    login_data: primary.login_data ?? secondary.login_data,
    card_data: primary.card_data ?? secondary.card_data,
    note_data: primary.note_data ?? secondary.note_data,
    server_key_data: primary.server_key_data ?? secondary.server_key_data,
    identity_data: primary.identity_data ?? secondary.identity_data,
    created_at: Math.min(primary.created_at || Date.now(), secondary.created_at || Date.now()),
    updated_at: Math.max(aTime, bTime),
  };
}

/**
 * Deduplicates an array of VaultItems by ID, sanitized TOTP secret, or (issuer + account) within the same item type.
 * Merges duplicate entries so no recovery codes, notes, tags, or polymorphic payloads are lost.
 */
export function deduplicateVaultItems(items: VaultItem[]): VaultItem[] {
  const result: VaultItem[] = [];

  for (const item of items) {
    const itemType = item.type || 'totp';
    const itemSecret = item.secret ? sanitizeBase32(item.secret) : '';
    const itemKey = `${(item.issuer || '').trim().toLowerCase()}:::${(item.account || '').trim().toLowerCase()}`;

    const existingIndex = result.findIndex((existing) => {
      // 1. Direct ID match (always same entity across devices, including soft-delete transitions)
      if (existing.id === item.id) return true;

      // Never merge different IDs across different item types or across active/trash states
      const existingType = existing.type || 'totp';
      if (existingType !== itemType) return false;
      if (Boolean(existing.deleted_at) !== Boolean(item.deleted_at)) return false;

      if (itemType === 'totp') {
        // 2. Exact TOTP secret match (must be at least 8 chars)
        if (itemSecret && itemSecret.length >= 8 && existing.secret) {
          if (sanitizeBase32(existing.secret) === itemSecret) return true;
        }
        // 3. Exact Issuer + Account match for TOTP (if both non-empty)
        const existingKey = `${(existing.issuer || '').trim().toLowerCase()}:::${(existing.account || '').trim().toLowerCase()}`;
        if (itemKey !== ':::' && existingKey === itemKey) return true;
      } else if (itemType === 'login') {
        const existingKey = `${(existing.issuer || '').trim().toLowerCase()}:::${(existing.account || '').trim().toLowerCase()}`;
        if (
          itemKey !== ':::' &&
          existingKey === itemKey &&
          (existing.login_data?.password || '') === (item.login_data?.password || '')
        ) {
          return true;
        }
      }

      return false;
    });

    if (existingIndex === -1) {
      result.push(item);
    } else {
      result[existingIndex] = mergeTwoVaultItems(result[existingIndex], item);
    }
  }

  return result;
}

/**
 * Item-level Last-Write-Wins reconciliation algorithm (3-Way Merge).
 * Resolves collisions between simultaneous edits on client and server.
 * Deduplicates items by ID, secret, and account name to prevent cross-device duplicates.
 */
export function reconcileVaultItems(
  localItems: VaultItem[],
  remoteItems: VaultItem[]
): VaultItem[] {
  return deduplicateVaultItems([...localItems, ...remoteItems]);
}
