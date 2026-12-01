/**
 * Vault Item Resolver, Secret Field Extractor & `rp://` Environment Injector Core.
 * Pure TypeScript/WebCrypto module (zero Node.js imports).
 */

import { generateTotp, getTotpRemainingSeconds } from '../crypto/totp.ts';
import type { VaultItem } from '../../types/vault.ts';

export const SECRET_URI_PREFIX = 'rp://';

export const INTERNAL_CLI_ENV_VARS = new Set<string>([
  'REVOLT_PASS_MASTER_PASSWORD',
  'REVOLT_PASS_SESSION_TOKEN',
  'REVOLT_PASS_AUTH_KEY',
  'REVOLT_PASS_KEYCHAIN_SECRET',
]);

export interface ItemLookupError extends Error {
  code: 'CLI_ITEM_NOT_FOUND' | 'CLI_AMBIGUOUS_ITEM' | 'CLI_FIELD_NOT_FOUND' | 'CLI_INVALID_URI';
}

function createLookupError(
  code: ItemLookupError['code'],
  message: string
): ItemLookupError {
  const err = new Error(message) as ItemLookupError;
  err.code = code;
  return err;
}

export function getItemDisplayLabel(item: VaultItem): string {
  const primary = item.name?.trim() || item.issuer.trim() || item.account.trim() || item.id;
  if (item.account.trim() && item.account.trim().toLowerCase() !== primary.toLowerCase()) {
    return `${primary} (${item.account.trim()})`;
  }
  return primary;
}

/**
 * Resolves a single active (non-trashed) VaultItem by:
 * 1. Exact ID match
 * 2. Unique ID prefix (>= 6 chars)
 * 3. Exact case-insensitive match on `name`, `issuer:account`, `issuer`, or `account`
 * 4. Unambiguous case-insensitive substring match across `name`, `issuer`, `account`, or `server_key_data.host`
 */
export function resolveVaultItem(
  items: readonly VaultItem[],
  query: string
): VaultItem {
  const cleanQuery = query.trim();
  if (!cleanQuery) {
    throw createLookupError('CLI_ITEM_NOT_FOUND', 'Item query cannot be empty.');
  }

  const activeItems = items.filter((item) => !item.deleted_at);
  const lowerQuery = cleanQuery.toLowerCase();

  // 1. Exact ID match
  const exactId = activeItems.find((item) => item.id === cleanQuery);
  if (exactId) return exactId;

  // 2. Unique ID prefix (>= 6 chars)
  if (cleanQuery.length >= 6) {
    const prefixMatches = activeItems.filter((item) => item.id.startsWith(cleanQuery));
    if (prefixMatches.length === 1) return prefixMatches[0];
  }

  // 3. Exact case-insensitive match on name, issuer:account, issuer, or account
  const exactNameMatches = activeItems.filter((item) => {
    const name = (item.name || '').trim().toLowerCase();
    const issuer = item.issuer.trim().toLowerCase();
    const account = item.account.trim().toLowerCase();
    const combined = `${issuer}:${account}`;
    return (
      (name !== '' && name === lowerQuery) ||
      (combined !== ':' && combined === lowerQuery) ||
      (issuer !== '' && issuer === lowerQuery) ||
      (account !== '' && account === lowerQuery)
    );
  });

  if (exactNameMatches.length === 1) {
    return exactNameMatches[0];
  }
  if (exactNameMatches.length > 1) {
    const candidates = exactNameMatches
      .map((i) => `  - ${i.id} [${i.type}] ${getItemDisplayLabel(i)}`)
      .join('\n');
    throw createLookupError(
      'CLI_AMBIGUOUS_ITEM',
      `Multiple vault items match "${cleanQuery}". Specify the exact ID or "issuer:account":\n${candidates}`
    );
  }

  // 4. Case-insensitive substring match
  const partialMatches = activeItems.filter((item) => {
    const haystack = [
      item.name || '',
      item.issuer,
      item.account,
      item.server_key_data?.host || '',
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(lowerQuery);
  });

  if (partialMatches.length === 1) {
    return partialMatches[0];
  }

  if (partialMatches.length > 1) {
    const candidates = partialMatches
      .map((i) => `  - ${i.id} [${i.type}] ${getItemDisplayLabel(i)}`)
      .join('\n');
    throw createLookupError(
      'CLI_AMBIGUOUS_ITEM',
      `Multiple vault items match "${cleanQuery}". Specify the exact ID or "issuer:account":\n${candidates}`
    );
  }

  throw createLookupError(
    'CLI_ITEM_NOT_FOUND',
    `No active vault item matched "${cleanQuery}". Run "rpctl list" to see available items.`
  );
}

export interface ExtractedFieldResult {
  field: string;
  value: string;
  isTotp: boolean;
  remainingSeconds?: number;
}

/**
 * Extracts a requested secret field (or generates an RFC 6238 TOTP code) from a VaultItem.
 */
export async function extractItemField(
  item: VaultItem,
  options: {
    field?: string;
    totp?: boolean;
    timeDriftOffsetMs?: number;
    timestampSeconds?: number;
  } = {}
): Promise<ExtractedFieldResult> {
  const timeDriftOffsetMs = options.timeDriftOffsetMs ?? 0;
  const requestedField = options.totp
    ? 'totp'
    : options.field?.trim().toLowerCase() || getDefaultFieldForItem(item);

  if (requestedField === 'totp') {
    const seed = item.secret?.trim() || item.login_data?.totp_seed?.trim() || '';
    if (!seed) {
      throw createLookupError(
        'CLI_FIELD_NOT_FOUND',
        `Item "${getItemDisplayLabel(item)}" does not contain a TOTP secret.`
      );
    }
    const token = await generateTotp(seed, {
      digits: item.digits || 6,
      period: item.period || 30,
      algorithm: item.algorithm || 'SHA1',
      timeDriftOffsetMs,
      timestampSeconds: options.timestampSeconds,
    });
    const remainingSeconds = getTotpRemainingSeconds(item.period || 30, timeDriftOffsetMs);
    return {
      field: 'totp',
      value: token,
      isTotp: true,
      remainingSeconds,
    };
  }

  if (requestedField.startsWith('custom:')) {
    const customName = requestedField.slice('custom:'.length).trim();
    const match = item.login_data?.custom_fields?.find(
      (f) => f.name.trim().toLowerCase() === customName
    );
    if (!match || match.value === '') {
      throw createLookupError(
        'CLI_FIELD_NOT_FOUND',
        `Custom field "${customName}" not found on item "${getItemDisplayLabel(item)}".`
      );
    }
    return { field: requestedField, value: match.value, isTotp: false };
  }

  let value: string | undefined;

  switch (requestedField) {
    case 'secret':
      value = item.secret || item.login_data?.totp_seed;
      break;
    case 'password':
      value = item.login_data?.password;
      break;
    case 'username':
      value = item.login_data?.username || item.server_key_data?.username || item.account;
      break;
    case 'private_key':
      value = item.server_key_data?.private_key;
      break;
    case 'public_key':
      value = item.server_key_data?.public_key;
      break;
    case 'passphrase':
      value = item.server_key_data?.passphrase;
      break;
    case 'api_token':
      value = item.server_key_data?.api_token;
      break;
    case 'host':
      value = item.server_key_data?.host;
      break;
    case 'notes':
      value = item.note_data?.content_markdown || item.notes;
      break;
    case 'card_number':
      value = item.card_data?.card_number;
      break;
    case 'cvv':
      value = item.card_data?.cvv;
      break;
    case 'pin':
      value = item.card_data?.pin;
      break;
    case 'email':
      value = item.identity_data?.email || item.account;
      break;
    case 'id_number':
      value = item.identity_data?.id_number;
      break;
    case 'passport_number':
      value = item.identity_data?.passport_number;
      break;
    default:
      throw createLookupError(
        'CLI_FIELD_NOT_FOUND',
        `Unsupported field "${requestedField}". Supported: totp, password, username, secret, private_key, public_key, passphrase, api_token, host, notes, card_number, cvv, pin, email, id_number, passport_number, custom:<name>.`
      );
  }

  if (!value) {
    throw createLookupError(
      'CLI_FIELD_NOT_FOUND',
      `Field "${requestedField}" is empty or unavailable on item "${getItemDisplayLabel(item)}".`
    );
  }

  return {
    field: requestedField,
    value,
    isTotp: false,
  };
}

function getDefaultFieldForItem(item: VaultItem): string {
  switch (item.type) {
    case 'totp':
      return 'totp';
    case 'login':
      return item.login_data?.password ? 'password' : item.login_data?.totp_seed ? 'totp' : 'username';
    case 'server_key':
      if (item.server_key_data?.api_token) return 'api_token';
      if (item.server_key_data?.private_key) return 'private_key';
      if (item.server_key_data?.passphrase) return 'passphrase';
      return 'host';
    case 'note':
      return 'notes';
    case 'card':
      return 'card_number';
    case 'identity':
      if (item.identity_data?.id_number) return 'id_number';
      if (item.identity_data?.passport_number) return 'passport_number';
      return 'email';
    default:
      return 'totp';
  }
}

export interface ParsedSecretUri {
  itemQuery: string;
  field?: string;
}

/**
 * Parses a Revolt Pass secret reference URI of the form:
 *   `rp://<itemQuery>/<field>` or `rp://<itemQuery>`
 * Supports URL-encoded item queries (e.g. `rp://My%20DB/password` or `rp://stripe/custom:webhook_secret`).
 */
export function parseSecretUri(uri: string): ParsedSecretUri {
  if (!uri.startsWith(SECRET_URI_PREFIX)) {
    throw createLookupError('CLI_INVALID_URI', `Secret reference must start with "${SECRET_URI_PREFIX}": ${uri}`);
  }

  const body = uri.slice(SECRET_URI_PREFIX.length).trim();
  if (!body) {
    throw createLookupError('CLI_INVALID_URI', `Empty secret reference URI: "${uri}".`);
  }

  const slashIdx = body.indexOf('/');
  if (slashIdx === -1) {
    return { itemQuery: decodeURIComponent(body) };
  }

  const rawItem = body.slice(0, slashIdx).trim();
  const rawField = body.slice(slashIdx + 1).trim();

  if (!rawItem) {
    throw createLookupError('CLI_INVALID_URI', `Missing item identifier in secret URI: "${uri}".`);
  }

  return {
    itemQuery: decodeURIComponent(rawItem),
    field: rawField ? decodeURIComponent(rawField) : undefined,
  };
}

/**
 * Parses a read-only environment template file (e.g. `.env.rp.template`) containing
 * `KEY=rp://item/field` entries without executing shell commands.
 */
export function parseEnvTemplateFile(content: string): Record<string, string> {
  const entries: Record<string, string> = {};
  const lines = content.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const withoutExport = trimmed.startsWith('export ') ? trimmed.slice('export '.length).trim() : trimmed;
    const eqIdx = withoutExport.indexOf('=');
    if (eqIdx <= 0) continue;

    const key = withoutExport.slice(0, eqIdx).trim();
    let val = withoutExport.slice(eqIdx + 1).trim();

    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }

    if (key) {
      entries[key] = val;
    }
  }

  return entries;
}

export interface ResolveEnvironmentOptions {
  baseEnv: Record<string, string | undefined>;
  envFlags?: readonly string[];
  templateEntries?: Record<string, string>;
  items: readonly VaultItem[];
  timeDriftOffsetMs?: number;
}

export interface ResolvedEnvironmentResult {
  childEnv: Record<string, string>;
  injectedKeys: string[];
  resolvedSecrets: string[];
}

/**
 * Builds the ephemeral child process environment for `rpctl run -- <command>`:
 * - Strips internal `REVOLT_PASS_*` auth variables so child processes never inherit master credentials.
 * - Resolves every `rp://...` reference in memory from `baseEnv`, `templateEntries`, and `--env` flags.
 * - Returns the resolved secrets list so optional output masking (`--mask`) can redact accidental leaks.
 */
export async function resolveEnvironmentSecrets(
  options: ResolveEnvironmentOptions
): Promise<ResolvedEnvironmentResult> {
  const merged: Record<string, string> = {};

  for (const [key, value] of Object.entries(options.baseEnv)) {
    if (value === undefined) continue;
    if (INTERNAL_CLI_ENV_VARS.has(key)) continue;
    merged[key] = value;
  }

  if (options.templateEntries) {
    for (const [key, value] of Object.entries(options.templateEntries)) {
      if (INTERNAL_CLI_ENV_VARS.has(key)) continue;
      merged[key] = value;
    }
  }

  if (options.envFlags) {
    for (const flagEntry of options.envFlags) {
      const eqIdx = flagEntry.indexOf('=');
      if (eqIdx <= 0) {
        throw createLookupError(
          'CLI_INVALID_URI',
          `Invalid --env argument "${flagEntry}". Expected format KEY=rp://item/field.`
        );
      }
      const key = flagEntry.slice(0, eqIdx).trim();
      const value = flagEntry.slice(eqIdx + 1);
      if (!INTERNAL_CLI_ENV_VARS.has(key)) {
        merged[key] = value;
      }
    }
  }

  const injectedKeys: string[] = [];
  const resolvedSecretsSet = new Set<string>();

  for (const [key, value] of Object.entries(merged)) {
    if (!value.startsWith(SECRET_URI_PREFIX)) continue;

    const parsed = parseSecretUri(value);
    const item = resolveVaultItem(options.items, parsed.itemQuery);
    const extracted = await extractItemField(item, {
      field: parsed.field,
      timeDriftOffsetMs: options.timeDriftOffsetMs,
    });

    merged[key] = extracted.value;
    injectedKeys.push(key);
    if (extracted.value.length >= 4) {
      resolvedSecretsSet.add(extracted.value);
    }
  }

  return {
    childEnv: merged,
    injectedKeys,
    resolvedSecrets: Array.from(resolvedSecretsSet),
  };
}

/**
 * Redacts any occurrence of resolved secret values (>= 4 chars) from a text chunk.
 * Used when `rpctl run --mask` pipes child stdout/stderr.
 */
export function redactSecrets(text: string, secrets: readonly string[]): string {
  if (!text || secrets.length === 0) return text;

  // Sort longest first so shorter substrings do not partially mask longer secrets
  const ordered = [...secrets]
    .filter((s) => s.length >= 4)
    .sort((a, b) => b.length - a.length);

  let output = text;
  for (const secret of ordered) {
    if (output.includes(secret)) {
      output = output.split(secret).join('[REDACTED:rpctl]');
    }
  }
  return output;
}
