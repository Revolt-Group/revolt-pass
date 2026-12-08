/**
 * Core Command Dispatcher for `rpctl` CLI (Milestone v2.6.0 / ADR-021).
 * Fully dependency-injectable (`CliDependencies`) for deterministic testing with
 * zero `console.log` calls and zero external runtime dependencies.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import readline from 'node:readline';
import {
  formatCliHelp,
  formatCliVersion,
  parseCliArgs,
} from '../src/lib/cli/args.ts';
import {
  extractItemField,
  getItemDisplayLabel,
  parseEnvTemplateFile,
  resolveEnvironmentSecrets,
  resolveVaultItem,
} from '../src/lib/cli/resolver.ts';
import {
  authenticateCliVault,
  fetchCliReceivedSharedItems,
  revokeCurrentCliSession,
  shareCliVaultItem,
  syncCliVault,
  type CliFetchFn,
  type EncryptedCliVaultCache,
} from '../src/lib/cli/remoteClient.ts';
import { decryptVault } from '../src/lib/crypto/vault.ts';
import { decryptFolderRecords } from '../src/lib/crypto/folders.ts';
import {
  DEFAULT_SESSION_TTL_MINUTES,
  OsKeychainAdapter,
  clearUnlockedSession,
  loadUnlockedSession,
  saveUnlockedSession,
  updateUnlockedSessionToken,
  type KeychainAdapter,
  type UnlockedCliSession,
} from './keychain.ts';
import {
  loadCliVaultCache,
  resolveCliHomeDir,
  saveCliVaultCache,
} from './localStore.ts';
import {
  DEFAULT_CLI_CLIPBOARD_TTL_SECONDS,
  OsClipboardAdapter,
  type ClipboardAdapter,
} from './clipboard.ts';
import { runCommandWithSecrets } from './processRunner.ts';
import {
  DEFAULT_SSH_AGENT_TTL_MINUTES,
  SshAgentServer,
  getDefaultSshAgentSocketPath,
  queryAgentIdentities,
  type ConfirmSignCallback,
} from './sshAgentServer.ts';
import type { Folder, VaultItem } from '../src/types/vault.ts';

export interface CliIo {
  stdout(text: string): void;
  stderr(text: string): void;
}

export interface CliDependencies {
  io?: CliIo;
  fetchImpl?: CliFetchFn;
  keychain?: KeychainAdapter;
  clipboard?: ClipboardAdapter;
  homeDir?: string;
  env?: Record<string, string | undefined>;
  platform?: NodeJS.Platform;
  now?: () => number;
  readPassword?: (promptLabel: string, fromStdin: boolean) => Promise<string>;
  confirmSign?: ConfirmSignCallback;
}

function getPlatformLabel(platform: NodeJS.Platform): string {
  if (platform === 'win32') return 'Windows';
  if (platform === 'darwin') return 'Macintosh';
  return 'Linux';
}

function generateCliPassword(length = 24): string {
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const digits = '23456789';
  const symbols = '!@#$%^&*()-_=+[]{}';
  const all = lower + upper + digits + symbols;
  const pick = (charset: string): string => charset[crypto.randomInt(charset.length)];

  const chars = [pick(lower), pick(upper), pick(digits), pick(symbols)];
  while (chars.length < length) {
    chars.push(pick(all));
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

async function defaultReadPassword(promptLabel: string, fromStdin: boolean): Promise<string> {
  if (fromStdin || !process.stdin.isTTY) {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
    }
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
  }

  return new Promise<string>((resolve) => {
    const stdin = process.stdin;
    const prevRaw = stdin.isRaw;
    process.stderr.write(promptLabel);
    if (typeof stdin.setRawMode === 'function') {
      stdin.setRawMode(true);
    }
    stdin.resume();

    let password = '';
    const cleanup = (): void => {
      stdin.off('data', onData);
      if (typeof stdin.setRawMode === 'function') {
        stdin.setRawMode(Boolean(prevRaw));
      }
      stdin.pause();
    };

    const onData = (buf: Buffer): void => {
      const text = buf.toString('utf8');
      for (const ch of text) {
        if (ch === '\r' || ch === '\n') {
          cleanup();
          process.stderr.write('\n');
          resolve(password);
          return;
        }
        if (ch === '\u0003') {
          cleanup();
          process.stderr.write('\n');
          process.exit(130);
        }
        if (ch === '\u007f' || ch === '\b') {
          password = Array.from(password).slice(0, -1).join('');
        } else if (ch >= ' ') {
          password += ch;
        }
      }
    };

    stdin.on('data', onData);
  });
}

let confirmPromptMutex: Promise<void> = Promise.resolve();

async function defaultConfirmPrompt(question: string): Promise<boolean> {
  let release!: () => void;
  const prev = confirmPromptMutex;
  confirmPromptMutex = new Promise<void>((res) => {
    release = res;
  });
  await prev;
  try {
    if (!process.stdin.isTTY) return false;
    return await new Promise<boolean>((resolve) => {
      const rl = readline.createInterface({
        input: process.stdin,
        output: process.stderr,
        terminal: true,
      });
      rl.question(question, (answer) => {
        rl.close();
        const normalized = answer.trim().toLowerCase();
        resolve(normalized === 'y' || normalized === 'yes');
      });
    });
  } finally {
    release();
  }
}

async function resolveActiveContext(params: {
  homeDir: string;
  keychain: KeychainAdapter;
  env: Record<string, string | undefined>;
  fetchImpl: CliFetchFn;
  platform: NodeJS.Platform;
  nowMs: number;
  instanceFlag?: string;
  usernameFlag?: string;
}): Promise<{
  cache: EncryptedCliVaultCache;
  session: UnlockedCliSession;
  ephemeralHeadless: boolean;
}> {
  const cached = loadCliVaultCache(params.homeDir);

  if (cached) {
    const activeSession = await loadUnlockedSession(params.keychain, cached.user_id, params.nowMs);
    if (activeSession) {
      return { cache: cached, session: activeSession, ephemeralHeadless: false };
    }
  }

  // Headless CI fallback: ephemeral in-RAM derivation when REVOLT_PASS_MASTER_PASSWORD is provided
  const envMasterPassword = params.env.REVOLT_PASS_MASTER_PASSWORD;
  const resolvedInstance = params.instanceFlag || params.env.REVOLT_PASS_INSTANCE || cached?.instance_url;
  const resolvedUsername = params.usernameFlag || params.env.REVOLT_PASS_USERNAME || cached?.username;

  if (envMasterPassword && resolvedInstance && resolvedUsername) {
    const auth = await authenticateCliVault({
      instanceUrl: resolvedInstance,
      username: resolvedUsername,
      masterPassword: envMasterPassword,
      platformLabel: getPlatformLabel(params.platform),
      fetchImpl: params.fetchImpl,
    });
    return {
      cache: auth.cache,
      session: {
        userId: auth.cache.user_id,
        masterKey: auth.masterKey,
        sessionToken: auth.sessionToken,
        unlockedAt: params.nowMs,
        expiresAt: params.nowMs + 60_000,
      },
      ephemeralHeadless: true,
    };
  }

  throw new Error('Vault is locked or session expired. Run "rpctl unlock" first.');
}

async function decryptCachedFolders(
  cache: EncryptedCliVaultCache,
  masterKey: CryptoKey
): Promise<Folder[]> {
  if (!cache.cached_folders || cache.cached_folders.length === 0) {
    return [];
  }
  return decryptFolderRecords(cache.cached_folders, cache.user_id, masterKey);
}

/**
 * Executes a `rpctl` CLI invocation and returns the process exit code (`0` on success).
 */
export async function runCli(
  argv: readonly string[],
  deps: CliDependencies = {}
): Promise<number> {
  const io: CliIo = deps.io ?? {
    stdout: (text: string) => { process.stdout.write(text); },
    stderr: (text: string) => { process.stderr.write(text); },
  };
  const env = deps.env ?? process.env;
  const platform = deps.platform ?? process.platform;
  const homeDir = resolveCliHomeDir(deps.homeDir, env);
  const keychain = deps.keychain ?? new OsKeychainAdapter(platform);
  const clipboard = deps.clipboard ?? new OsClipboardAdapter(platform);
  const fetchImpl = deps.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const now = deps.now ?? (() => Date.now());
  const readPassword = deps.readPassword ?? defaultReadPassword;

  try {
    const parsed = parseCliArgs(argv);

    if (parsed.command === 'version') {
      io.stdout(`${formatCliVersion()}\n`);
      return 0;
    }

    if (parsed.command === 'help') {
      io.stdout(`${formatCliHelp()}\n`);
      return 0;
    }

    // -----------------------------------------------------------------------
    // rpctl unlock
    // -----------------------------------------------------------------------
    if (parsed.command === 'unlock') {
      const existingCache = loadCliVaultCache(homeDir);
      const instanceUrl =
        parsed.flags.instance ||
        env.REVOLT_PASS_INSTANCE ||
        existingCache?.instance_url;
      const username =
        parsed.flags.username ||
        env.REVOLT_PASS_USERNAME ||
        existingCache?.username;

      if (!instanceUrl) {
        throw new Error('Instance URL is required. Pass --instance https://<your-instance> or set REVOLT_PASS_INSTANCE.');
      }
      if (!username) {
        throw new Error('Username is required. Pass --username <user> or set REVOLT_PASS_USERNAME.');
      }

      const masterPassword =
        (!parsed.flags.passwordStdin && env.REVOLT_PASS_MASTER_PASSWORD) ||
        (await readPassword(`Master password for @${username}: `, parsed.flags.passwordStdin));

      if (!masterPassword) {
        throw new Error('Master password cannot be empty.');
      }

      const auth = await authenticateCliVault({
        instanceUrl,
        username,
        masterPassword,
        platformLabel: getPlatformLabel(platform),
        fetchImpl,
      });

      // Purge previous user's keychain entry when switching accounts
      if (existingCache && existingCache.user_id && existingCache.user_id !== auth.cache.user_id) {
        await clearUnlockedSession(keychain, existingCache.user_id).catch(() => false);
      }

      saveCliVaultCache(homeDir, auth.cache);
      const ttlMinutes = parsed.flags.ttl ?? DEFAULT_SESSION_TTL_MINUTES;
      const sessionMeta = await saveUnlockedSession(keychain, {
        userId: auth.cache.user_id,
        masterKey: auth.masterKey,
        sessionToken: auth.sessionToken,
        ttlMinutes,
        nowMs: now(),
      });

      if (parsed.flags.json) {
        io.stdout(
          `${JSON.stringify({
            status: 'unlocked',
            username: auth.cache.username,
            instance_url: auth.cache.instance_url,
            version: auth.cache.version,
            item_count: auth.items.filter((i) => !i.deleted_at).length,
            folder_count: auth.folders.length,
            keychain_backend: keychain.backendName,
            expires_at: sessionMeta.expiresAt,
          }, null, 2)}\n`
        );
      } else {
        const activeCount = auth.items.filter((i) => !i.deleted_at).length;
        io.stdout(
          `Unlocked @${auth.cache.username} (${activeCount} items, ${auth.folders.length} folders, v${auth.cache.version}).\n` +
          `Session stored in ${keychain.backendName} for ${ttlMinutes}m.\n`
        );
      }
      return 0;
    }

    // -----------------------------------------------------------------------
    // rpctl lock
    // -----------------------------------------------------------------------
    if (parsed.command === 'lock') {
      const cached = loadCliVaultCache(homeDir);
      if (!cached) {
        io.stdout('No local CLI vault configured (already locked).\n');
        return 0;
      }

      let revokedRemotely = false;
      if (parsed.flags.revoke) {
        const active = await loadUnlockedSession(keychain, cached.user_id, now());
        if (active) {
          revokedRemotely = await revokeCurrentCliSession(
            cached.instance_url,
            cached.user_id,
            active.sessionToken,
            fetchImpl,
            getPlatformLabel(platform)
          );
        }
      }

      await clearUnlockedSession(keychain, cached.user_id);

      if (parsed.flags.json) {
        io.stdout(
          `${JSON.stringify({
            status: 'locked',
            username: cached.username,
            revoked_remotely: revokedRemotely,
          }, null, 2)}\n`
        );
      } else {
        io.stdout(
          `Locked @${cached.username} and purged ephemeral session from ${keychain.backendName}` +
          `${revokedRemotely ? ' (remote session revoked)' : ''}.\n`
        );
      }
      return 0;
    }

    // -----------------------------------------------------------------------
    // rpctl status
    // -----------------------------------------------------------------------
    if (parsed.command === 'status') {
      const cached = loadCliVaultCache(homeDir);
      if (!cached) {
        if (parsed.flags.json) {
          io.stdout(`${JSON.stringify({ configured: false, locked: true }, null, 2)}\n`);
        } else {
          io.stdout('Revolt Pass CLI: not configured. Run "rpctl unlock --instance <url> --username <user>".\n');
        }
        return 0;
      }

      const active = await loadUnlockedSession(keychain, cached.user_id, now());
      const remainingSeconds = active ? Math.max(0, Math.floor((active.expiresAt - now()) / 1000)) : 0;

      if (parsed.flags.json) {
        io.stdout(
          `${JSON.stringify({
            configured: true,
            locked: !active,
            instance_url: cached.instance_url,
            username: cached.username,
            version: cached.version,
            sync_status: cached.sync_status,
            kdf_algorithm: cached.kdf_algorithm,
            keychain_backend: keychain.backendName,
            remaining_seconds: remainingSeconds,
          }, null, 2)}\n`
        );
      } else {
        io.stdout(
          [
            `Account:   @${cached.username}`,
            `Instance:  ${cached.instance_url}`,
            `Vault:     v${cached.version} (${cached.sync_status}, KDF: ${cached.kdf_algorithm})`,
            `Session:   ${active ? `UNLOCKED (${remainingSeconds}s remaining in ${keychain.backendName})` : 'LOCKED'}`,
          ].join('\n') + '\n'
        );
      }
      return 0;
    }

    // -----------------------------------------------------------------------
    // rpctl sync
    // -----------------------------------------------------------------------
    if (parsed.command === 'sync') {
      const ctx = await resolveActiveContext({
        homeDir,
        keychain,
        env,
        fetchImpl,
        platform,
        nowMs: now(),
        instanceFlag: parsed.flags.instance,
        usernameFlag: parsed.flags.username,
      });

      const result = await syncCliVault({
        cache: ctx.cache,
        masterKey: ctx.session.masterKey,
        sessionToken: ctx.session.sessionToken,
        platformLabel: getPlatformLabel(platform),
        fetchImpl,
      });

      saveCliVaultCache(homeDir, result.cache);
      if (!ctx.ephemeralHeadless && result.sessionToken !== ctx.session.sessionToken) {
        await updateUnlockedSessionToken(keychain, ctx.session, result.sessionToken);
      }

      const activeCount = result.items.filter((i) => !i.deleted_at).length;
      if (parsed.flags.json) {
        io.stdout(
          `${JSON.stringify({
            action: result.action,
            version: result.cache.version,
            item_count: activeCount,
            folder_count: result.folders.length,
            time_drift_offset_ms: result.cache.time_drift_offset_ms,
          }, null, 2)}\n`
        );
      } else {
        io.stdout(
          `Synced @${result.cache.username} (${result.action}) -> v${result.cache.version} (${activeCount} items, ${result.folders.length} folders).\n`
        );
      }
      return 0;
    }

    // -----------------------------------------------------------------------
    // rpctl list
    // -----------------------------------------------------------------------
    if (parsed.command === 'list') {
      const ctx = await resolveActiveContext({
        homeDir,
        keychain,
        env,
        fetchImpl,
        platform,
        nowMs: now(),
        instanceFlag: parsed.flags.instance,
        usernameFlag: parsed.flags.username,
      });

      const personalItems = await decryptVault(
        ctx.cache.encrypted_blob,
        ctx.cache.iv,
        ctx.session.masterKey
      );
      const folders = await decryptCachedFolders(ctx.cache, ctx.session.masterKey);
      const folderMap = new Map<string, string>(folders.map((f) => [f.id, f.name]));

      let allItems: VaultItem[] = personalItems.filter((i) => !i.deleted_at);
      if (parsed.flags.shared) {
        const received = await fetchCliReceivedSharedItems(
          ctx.cache,
          ctx.session.masterKey,
          ctx.session.sessionToken,
          fetchImpl,
          getPlatformLabel(platform)
        );
        allItems = [...allItems, ...received];
      }

      if (parsed.flags.type) {
        const typeFilter = parsed.flags.type.trim().toLowerCase();
        allItems = allItems.filter((i) => i.type.toLowerCase() === typeFilter);
      }

      if (parsed.flags.folder) {
        const folderFilter = parsed.flags.folder.trim().toLowerCase();
        allItems = allItems.filter((i) => {
          if (!i.folder_id) return false;
          const folderName = (folderMap.get(i.folder_id) || '').toLowerCase();
          return i.folder_id.toLowerCase() === folderFilter || folderName === folderFilter;
        });
      }

      if (parsed.flags.json) {
        io.stdout(
          `${JSON.stringify({
            folders: folders.map((f) => ({ id: f.id, name: f.name })),
            items: allItems.map((i) => ({
              id: i.id,
              type: i.type,
              name: i.name || i.issuer,
              issuer: i.issuer,
              account: i.account,
              folder: i.folder_id ? folderMap.get(i.folder_id) ?? i.folder_id : null,
              shared_from: i.shared_meta?.owner_username ?? null,
            })),
          }, null, 2)}\n`
        );
        return 0;
      }

      if (allItems.length === 0) {
        io.stdout('No matching items in vault.\n');
        return 0;
      }

      const lines = allItems.map((item) => {
        const shortId = item.id.slice(0, 8);
        const folderTag = item.folder_id ? ` [${folderMap.get(item.folder_id) ?? item.folder_id}]` : '';
        const sharedTag = item.shared_meta ? ` (shared by @${item.shared_meta.owner_username})` : '';
        return `${shortId}  ${item.type.padEnd(10)}  ${getItemDisplayLabel(item)}${folderTag}${sharedTag}`;
      });
      io.stdout(`${lines.join('\n')}\n`);
      return 0;
    }

    // -----------------------------------------------------------------------
    // rpctl get <item> [--raw] [--totp] [--field <f>] [--clip-ttl <s>] [--json]
    // -----------------------------------------------------------------------
    if (parsed.command === 'get') {
      const query = parsed.positionals[0];
      if (!query) {
        throw new Error('Usage: rpctl get <item> [--raw] [--totp] [--field <field>]');
      }

      const ctx = await resolveActiveContext({
        homeDir,
        keychain,
        env,
        fetchImpl,
        platform,
        nowMs: now(),
        instanceFlag: parsed.flags.instance,
        usernameFlag: parsed.flags.username,
      });

      const personalItems = await decryptVault(
        ctx.cache.encrypted_blob,
        ctx.cache.iv,
        ctx.session.masterKey
      );
      let candidateItems = personalItems;
      if (parsed.flags.shared) {
        const received = await fetchCliReceivedSharedItems(
          ctx.cache,
          ctx.session.masterKey,
          ctx.session.sessionToken,
          fetchImpl,
          getPlatformLabel(platform)
        );
        candidateItems = [...personalItems, ...received];
      }

      const item = resolveVaultItem(candidateItems, query);
      const extracted = await extractItemField(item, {
        field: parsed.flags.field,
        totp: parsed.flags.totp,
        timeDriftOffsetMs: ctx.cache.time_drift_offset_ms,
      });

      if (parsed.flags.raw) {
        io.stdout(`${extracted.value}\n`);
        return 0;
      }

      if (parsed.flags.json) {
        io.stdout(
          `${JSON.stringify({
            id: item.id,
            type: item.type,
            label: getItemDisplayLabel(item),
            field: extracted.field,
            value: extracted.value,
            is_totp: extracted.isTotp,
            remaining_seconds: extracted.remainingSeconds ?? null,
          }, null, 2)}\n`
        );
        return 0;
      }

      const clipTtl = parsed.flags.clipTtl ?? DEFAULT_CLI_CLIPBOARD_TTL_SECONDS;
      await clipboard.copySecret(extracted.value, clipTtl);
      const suffix = extracted.isTotp && extracted.remainingSeconds !== undefined
        ? ` (valid for ${extracted.remainingSeconds}s)`
        : '';
      io.stdout(
        `Copied "${extracted.field}" for ${getItemDisplayLabel(item)} to clipboard${suffix}. Auto-clearing in ${clipTtl}s.\n`
      );
      return 0;
    }

    // -----------------------------------------------------------------------
    // rpctl gen [--length <8..128>] [--raw] [--clip-ttl <s>] [--json]
    // -----------------------------------------------------------------------
    if (parsed.command === 'gen') {
      const length = parsed.flags.length ?? 24;
      const generated = generateCliPassword(length);

      if (parsed.flags.raw) {
        io.stdout(`${generated}\n`);
        return 0;
      }
      if (parsed.flags.json) {
        io.stdout(`${JSON.stringify({ password: generated, length }, null, 2)}\n`);
        return 0;
      }
      const clipTtl = parsed.flags.clipTtl ?? DEFAULT_CLI_CLIPBOARD_TTL_SECONDS;
      await clipboard.copySecret(generated, clipTtl);
      io.stdout(`Generated ${length}-character password and copied to clipboard. Auto-clearing in ${clipTtl}s.\n`);
      return 0;
    }

    // -----------------------------------------------------------------------
    // rpctl share <item> --to <@username> [--permissions read|write] [--fingerprint <fp>]
    // -----------------------------------------------------------------------
    if (parsed.command === 'share') {
      const query = parsed.positionals[0];
      const recipient = parsed.flags.to;
      if (!query || !recipient) {
        throw new Error('Usage: rpctl share <item> --to <@username> [--permissions read|write]');
      }

      const ctx = await resolveActiveContext({
        homeDir,
        keychain,
        env,
        fetchImpl,
        platform,
        nowMs: now(),
        instanceFlag: parsed.flags.instance,
        usernameFlag: parsed.flags.username,
      });

      const items = await decryptVault(
        ctx.cache.encrypted_blob,
        ctx.cache.iv,
        ctx.session.masterKey
      );
      const item = resolveVaultItem(items, query);

      const shareResult = await shareCliVaultItem({
        cache: ctx.cache,
        masterKey: ctx.session.masterKey,
        sessionToken: ctx.session.sessionToken,
        item,
        recipientUsername: recipient,
        permissions: parsed.flags.permissions ?? 'read',
        expectedFingerprint: parsed.flags.fingerprint,
        platformLabel: getPlatformLabel(platform),
        fetchImpl,
      });

      saveCliVaultCache(homeDir, shareResult.updatedCache);

      if (parsed.flags.json) {
        io.stdout(
          `${JSON.stringify({
            shared_item_id: shareResult.sharedItemId,
            item_label: getItemDisplayLabel(item),
            recipient: shareResult.recipientUsername,
            recipient_fingerprint: shareResult.recipientFingerprint,
            permissions: shareResult.permissions,
            version: shareResult.version,
          }, null, 2)}\n`
        );
      } else {
        io.stdout(
          `Shared "${getItemDisplayLabel(item)}" with @${shareResult.recipientUsername} (${shareResult.permissions}, id: ${shareResult.sharedItemId}).\n` +
          `Recipient ECDH P-384 Fingerprint (VEC-NEW-01): ${shareResult.recipientFingerprint}\n`
        );
      }
      return 0;
    }

    // -----------------------------------------------------------------------
    // rpctl run [--env KEY=rp://...] [--env-file <path>] [--mask] -- <cmd> [args...]
    // -----------------------------------------------------------------------
    if (parsed.command === 'run') {
      const childCommand = parsed.commandArgs[0] ?? parsed.positionals[0];
      const childArgs = parsed.commandArgs.length > 0
        ? parsed.commandArgs.slice(1)
        : parsed.positionals.slice(1);

      if (!childCommand) {
        throw new Error('Usage: rpctl run [--env KEY=rp://item/field] [--env-file <template>] [--mask] -- <command> [args...]');
      }

      const ctx = await resolveActiveContext({
        homeDir,
        keychain,
        env,
        fetchImpl,
        platform,
        nowMs: now(),
        instanceFlag: parsed.flags.instance,
        usernameFlag: parsed.flags.username,
      });

      const items = await decryptVault(
        ctx.cache.encrypted_blob,
        ctx.cache.iv,
        ctx.session.masterKey
      );

      let templateEntries: Record<string, string> | undefined;
      if (parsed.flags.envFile) {
        const content = fs.readFileSync(parsed.flags.envFile, 'utf8');
        templateEntries = parseEnvTemplateFile(content);
      }

      const resolved = await resolveEnvironmentSecrets({
        baseEnv: env,
        envFlags: parsed.flags.env,
        templateEntries,
        items,
        timeDriftOffsetMs: ctx.cache.time_drift_offset_ms,
      });

      return await runCommandWithSecrets({
        command: childCommand,
        args: childArgs,
        childEnv: resolved.childEnv,
        secretsToMask: resolved.resolvedSecrets,
        maskOutput: parsed.flags.mask,
        stdout: deps.io ? io.stdout : undefined,
        stderr: deps.io ? io.stderr : undefined,
      });
    }

    // -----------------------------------------------------------------------
    // rpctl ssh-agent <start|status|list-keys>
    // -----------------------------------------------------------------------
    if (parsed.command === 'ssh-agent') {
      const subcommand = (parsed.positionals[0] || 'status').toLowerCase();
      const socketPath =
        parsed.flags.socket ||
        env.SSH_AUTH_SOCK ||
        getDefaultSshAgentSocketPath(homeDir, platform, env);

      if (subcommand === 'status') {
        try {
          const identities = await queryAgentIdentities(socketPath);
          if (parsed.flags.json) {
            io.stdout(
              `${JSON.stringify({
                running: true,
                socket: socketPath,
                key_count: identities.length,
              }, null, 2)}\n`
            );
          } else {
            io.stdout(`SSH Agent running at ${socketPath} (${identities.length} keys loaded).\n`);
          }
          return 0;
        } catch {
          if (parsed.flags.json) {
            io.stdout(`${JSON.stringify({ running: false, socket: socketPath, key_count: 0 }, null, 2)}\n`);
          } else {
            io.stdout(`SSH Agent not running at ${socketPath}.\n`);
          }
          return 1;
        }
      }

      if (subcommand === 'list-keys') {
        try {
          const identities = await queryAgentIdentities(socketPath);
          if (parsed.flags.json) {
            io.stdout(
              `${JSON.stringify(
                identities.map((id) => ({
                  key_type: id.keyType,
                  fingerprint: id.fingerprint,
                  comment: id.comment,
                })),
                null,
                2
              )}\n`
            );
          } else if (identities.length === 0) {
            io.stdout('SSH Agent has 0 active keys (locked or no server_key items).\n');
          } else {
            const lines = identities.map((id) => `${id.keyType}  ${id.fingerprint}  ${id.comment}`);
            io.stdout(`${lines.join('\n')}\n`);
          }
          return 0;
        } catch (err: unknown) {
          throw new Error(
            `Could not reach SSH Agent at ${socketPath}: ${err instanceof Error ? err.message : String(err)}`
          );
        }
      }

      if (subcommand === 'start') {
        const ctx = await resolveActiveContext({
          homeDir,
          keychain,
          env,
          fetchImpl,
          platform,
          nowMs: now(),
          instanceFlag: parsed.flags.instance,
          usernameFlag: parsed.flags.username,
        });

        const items = await decryptVault(
          ctx.cache.encrypted_blob,
          ctx.cache.iv,
          ctx.session.masterKey
        );

        const ttlMinutes = parsed.flags.ttl ?? DEFAULT_SSH_AGENT_TTL_MINUTES;
        const targetSocket = parsed.flags.socket || getDefaultSshAgentSocketPath(homeDir, platform, env);

        const confirmSign: ConfirmSignCallback | undefined =
          deps.confirmSign ??
          (parsed.flags.confirm
            ? async (info) =>
                defaultConfirmPrompt(
                  `Allow SSH signature with "${info.comment}" (${info.fingerprint})? [y/N]: `
                )
            : undefined);

        const agent = new SshAgentServer({
          socketPath: targetSocket,
          ttlMs: Math.round(ttlMinutes * 60 * 1000),
          confirmSign,
          onAutoLock: () => {
            io.stderr('Revolt Pass SSH Agent auto-locked after idle timeout. All private keys wiped from RAM.\n');
          },
        });

        const { loaded, skipped, skippedReasons } = await agent.loadFromVaultItems(items);
        if (skippedReasons.length > 0) {
          for (const reason of skippedReasons) {
            io.stderr(`Warning: skipped SSH key — ${reason}\n`);
          }
        }
        await agent.start();

        const exportHint = platform === 'win32'
          ? `$env:SSH_AUTH_SOCK = "${targetSocket}"`
          : `export SSH_AUTH_SOCK="${targetSocket}"`;

        io.stdout(
          `Revolt Pass Zero-Knowledge SSH Agent listening on ${targetSocket}\n` +
          `Loaded ${loaded} server_key identit${loaded === 1 ? 'y' : 'ies'}${skipped > 0 ? ` (${skipped} skipped)` : ''}; auto-lock TTL: ${ttlMinutes}m.\n` +
          `Configure your shell:\n  ${exportHint}\n` +
          `Press Ctrl+C to lock and wipe keys from RAM.\n`
        );

        await new Promise<void>((resolve) => {
          const shutdown = (): void => {
            process.off('SIGINT', shutdown);
            process.off('SIGTERM', shutdown);
            void agent.stop().then(() => {
              io.stdout('SSH Agent stopped and keys wiped from RAM.\n');
              resolve();
            });
          };
          process.on('SIGINT', shutdown);
          process.on('SIGTERM', shutdown);
        });
        return 0;
      }

      throw new Error(`Unknown ssh-agent subcommand "${subcommand}". Expected start, status, or list-keys.`);
    }

    return 0;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`rpctl error: ${message}\n`);
    return 1;
  }
}
