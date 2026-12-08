// @vitest-environment node

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, afterEach } from 'vitest';
import { APP_VERSION } from '../../constants/version.ts';
import {
  formatCliHelp,
  formatCliVersion,
  parseCliArgs,
} from './args.ts';
import {
  extractItemField,
  parseEnvTemplateFile,
  parseSecretUri,
  redactSecrets,
  resolveEnvironmentSecrets,
  resolveVaultItem,
} from './resolver.ts';
import type { CliFetchFn } from './remoteClient.ts';
import { deriveAuthKey, deriveMasterKeyDirect, generateSalt } from '../crypto/kdf.ts';
import { bytesToBase64, encryptVault } from '../crypto/vault.ts';
import {
  createRemoteFolder,
  decryptFolderName,
  decryptFolderRecords,
  deleteRemoteFolder,
  encryptFolderName,
  fetchRemoteFolders,
} from '../crypto/folders.ts';
import { exportECDHPublicKey, generateUserECDHKeyPair, wrapECDHPrivateKey } from '../crypto/sharing.ts';
import { hashToken } from '../../worker/api.ts';
import { runCli, type CliIo } from '../../../cli/app.ts';
import { InMemoryKeychainAdapter } from '../../../cli/keychain.ts';
import { getCliVaultCachePath, loadCliVaultCache, saveCliVaultCache } from '../../../cli/localStore.ts';
import type { ClipboardAdapter } from '../../../cli/clipboard.ts';
import type { SharedItemRecord, VaultItem } from '../../types/vault.ts';

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'revolt-pass-cli-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

function createCaptureIo(): { io: CliIo; getStdout: () => string; getStderr: () => string } {
  let out = '';
  let err = '';
  return {
    io: {
      stdout: (text: string) => { out += text; },
      stderr: (text: string) => { err += text; },
    },
    getStdout: () => out,
    getStderr: () => err,
  };
}

function createMockClipboard(): ClipboardAdapter & { lastSecret: string | null; lastTtl: number | null } {
  const mock = {
    lastSecret: null as string | null,
    lastTtl: null as number | null,
    async copySecret(secret: string, autoClearSeconds: number): Promise<void> {
      mock.lastSecret = secret;
      mock.lastTtl = autoClearSeconds;
    },
  };
  return mock;
}

function buildSampleItems(folderId?: string): VaultItem[] {
  const now = Date.now();
  return [
    {
      id: 'item-github-111111',
      type: 'totp',
      name: 'GitHub',
      issuer: 'GitHub',
      account: 'alice@revolt.dev',
      secret: 'JBSWY3DPEHPK3PXP',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      folder_id: folderId,
      created_at: now,
      updated_at: now,
    },
    {
      id: 'item-proddb-222222',
      type: 'login',
      name: 'prod-db',
      issuer: 'PostgreSQL',
      account: 'db_admin',
      secret: '',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      folder_id: folderId,
      login_data: {
        username: 'db_admin',
        password: 'SuperSecretDbPassword!99',
        totp_seed: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
        custom_fields: [
          { id: 'cf1', name: 'webhook_secret', value: 'whsec_test_987654321', is_secret: true },
        ],
      },
      created_at: now,
      updated_at: now,
    },
    {
      id: 'item-aws-333333',
      type: 'server_key',
      name: 'aws-prod',
      issuer: 'AWS',
      account: 'deploy',
      secret: '',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      server_key_data: {
        host: 'bastion.revolt.internal',
        port: 22,
        username: 'deploy',
        api_token: 'aws_live_token_abcdef12345',
        passphrase: 'ssh-key-passphrase',
      },
      created_at: now,
      updated_at: now,
    },
    {
      id: 'item-trashed-444444',
      type: 'login',
      name: 'OldService',
      issuer: 'OldService',
      account: 'old@example.com',
      secret: '',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      deleted_at: now - 1000,
      login_data: { password: 'should-never-resolve' },
      created_at: now,
      updated_at: now,
    },
  ];
}

interface MockServerState {
  users: Map<string, {
    id: string;
    username: string;
    kdf_salt: string;
    kdf_algorithm: 'argon2id' | 'pbkdf2';
    auth_verifier_hash: string;
    ecdh_public_key?: string;
    wrapped_ecdh_private_key?: string;
  }>;
  vaults: Map<string, { encrypted_blob: string; iv: string; version: number; updated_at: number }>;
  folders: Map<string, Array<{ id: string; user_id: string; encrypted_name: string; created_at: number }>>;
  sessions: Map<string, { id: string; user_id: string; token: string; prevToken?: string; revoked: boolean }>;
  sharedItems: SharedItemRecord[];
  rotationCount: number;
}

function createMockWorkerFetch(state: MockServerState): CliFetchFn {
  return async (input, init) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    const method = (init?.method || 'GET').toUpperCase();
    const headers = new Headers(init?.headers);
    const jsonRes = (body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json', ...extraHeaders },
      });

    if (method === 'GET' && url.pathname === '/api/time') {
      return jsonRes({ success: true, data: { server_time_utc: Date.now() }, timestamp: Date.now() });
    }

    if (method === 'GET' && url.pathname === '/api/auth/salt') {
      const uname = (url.searchParams.get('username') || '').toLowerCase();
      const user = Array.from(state.users.values()).find((u) => u.username === uname);
      if (!user) return jsonRes({ success: false, error: { code: 'USER_NOT_FOUND' } }, 404);
      return jsonRes({
        success: true,
        data: {
          user_id: user.id,
          kdf_salt: user.kdf_salt,
          kdf_algorithm: user.kdf_algorithm,
        },
      });
    }

    if (method === 'POST' && url.pathname === '/api/auth/session') {
      const body = JSON.parse(String(init?.body || '{}')) as {
        user_id?: string;
        auth_key?: string;
      };
      const user = body.user_id ? state.users.get(body.user_id) : undefined;
      if (!user || !body.auth_key) {
        return jsonRes({ success: false, error: { code: 'INVALID_CREDENTIALS' } }, 401);
      }
      const candidateHash = await hashToken(body.auth_key);
      if (candidateHash !== user.auth_verifier_hash) {
        return jsonRes({ success: false, error: { code: 'INVALID_CREDENTIALS' } }, 401);
      }
      const token = `tok_${user.username}_${state.sessions.size + 1}`;
      const sessionId = `ses_${state.sessions.size + 1}`;
      state.sessions.set(sessionId, { id: sessionId, user_id: user.id, token, revoked: false });
      return jsonRes({
        success: true,
        data: { session_token: token, verifier_enrolled: true },
      });
    }

    const userId = headers.get('X-User-Id') || '';
    const sessionToken = headers.get('X-Session-Token') || '';
    const activeSession = Array.from(state.sessions.values()).find(
      (s) => s.user_id === userId && !s.revoked && (s.token === sessionToken || s.prevToken === sessionToken)
    );
    if (!activeSession) {
      return jsonRes({ success: false, error: { code: 'SESSION_REVOKED' } }, 401);
    }

    if (method === 'GET' && url.pathname === '/api/vault') {
      const vault = state.vaults.get(userId);
      if (!vault) return jsonRes({ success: false }, 404);

      state.rotationCount += 1;
      const rotated = `tok_rot_${state.rotationCount}`;
      activeSession.prevToken = activeSession.token;
      activeSession.token = rotated;

      const etag = `"v${vault.version}"`;
      if (headers.get('If-None-Match') === etag) {
        return new Response(null, {
          status: 304,
          headers: { ETag: etag, 'X-New-Session-Token': rotated },
        });
      }

      return jsonRes(
        { success: true, data: { user_id: userId, ...vault } },
        200,
        { ETag: etag, 'X-New-Session-Token': rotated }
      );
    }

    if (method === 'PUT' && url.pathname === '/api/vault') {
      const vault = state.vaults.get(userId);
      const body = JSON.parse(String(init?.body || '{}')) as {
        encrypted_blob: string;
        iv: string;
        version: number;
      };
      if (!vault || body.version !== vault.version + 1) {
        return jsonRes({ success: false, error: { code: 'VAULT_VERSION_CONFLICT' } }, 409);
      }
      state.vaults.set(userId, {
        encrypted_blob: body.encrypted_blob,
        iv: body.iv,
        version: body.version,
        updated_at: Math.floor(Date.now() / 1000),
      });
      return jsonRes({ success: true, data: { user_id: userId, version: body.version } });
    }

    if (method === 'GET' && url.pathname === '/api/folders') {
      return jsonRes({ success: true, data: { folders: state.folders.get(userId) || [] } });
    }

    if (method === 'GET' && url.pathname === '/api/users/me/ecdh-key') {
      const user = state.users.get(userId);
      return jsonRes({
        success: true,
        data: {
          user_id: userId,
          ecdh_public_key: user?.ecdh_public_key ?? null,
          wrapped_ecdh_private_key: user?.wrapped_ecdh_private_key ?? null,
        },
      });
    }

    if (method === 'POST' && url.pathname === '/api/users/me/ecdh-key') {
      const user = state.users.get(userId);
      const body = JSON.parse(String(init?.body || '{}')) as {
        ecdh_public_key: string;
        wrapped_ecdh_private_key?: string;
      };
      if (user) {
        user.ecdh_public_key = body.ecdh_public_key;
        user.wrapped_ecdh_private_key = body.wrapped_ecdh_private_key;
      }
      return jsonRes({ success: true, data: { user_id: userId, ...body } });
    }

    const pubMatch = url.pathname.match(/^\/api\/users\/([^/]+)\/public-key$/);
    if (method === 'GET' && pubMatch) {
      const targetName = decodeURIComponent(pubMatch[1]).toLowerCase();
      const target = Array.from(state.users.values()).find((u) => u.username === targetName);
      if (!target || !target.ecdh_public_key) {
        return jsonRes({ success: false, error: { code: 'ECDH_PUBLIC_KEY_NOT_FOUND' } }, 404);
      }
      return jsonRes({
        success: true,
        data: { user_id: target.id, username: target.username, ecdh_public_key: target.ecdh_public_key },
      });
    }

    if (method === 'POST' && url.pathname === '/api/shared-items') {
      const owner = state.users.get(userId);
      const body = JSON.parse(String(init?.body || '{}')) as {
        recipient_username: string;
        source_item_id: string;
        encrypted_item: string;
        item_iv: string;
        encrypted_item_key: string;
        key_iv: string;
        permissions: 'read' | 'write';
      };
      const id = `shi_${state.sharedItems.length + 1}`;
      state.sharedItems.push({
        id,
        owner_username: owner?.username || userId,
        owner_ecdh_public_key: owner?.ecdh_public_key,
        recipient_username: body.recipient_username,
        source_item_id: body.source_item_id,
        encrypted_item: body.encrypted_item,
        item_iv: body.item_iv,
        encrypted_item_key: body.encrypted_item_key,
        key_iv: body.key_iv,
        permissions: body.permissions,
        version: 1,
        created_at: Math.floor(Date.now() / 1000),
      });
      return jsonRes(
        {
          success: true,
          data: {
            shared_item_id: id,
            recipient_username: body.recipient_username,
            permissions: body.permissions,
            version: 1,
          },
        },
        201
      );
    }

    if (method === 'GET' && url.pathname === '/api/shared-items') {
      const me = state.users.get(userId);
      const received = state.sharedItems.filter((s) => s.recipient_username === me?.username);
      return jsonRes({ success: true, data: { received } });
    }

    if (method === 'GET' && url.pathname === '/api/sessions') {
      const list = Array.from(state.sessions.values())
        .filter((s) => s.user_id === userId && !s.revoked)
        .map((s) => ({ id: s.id, is_current: s.id === activeSession.id }));
      return jsonRes({ success: true, data: { sessions: list } });
    }

    const delSesMatch = url.pathname.match(/^\/api\/sessions\/([^/]+)$/);
    if (method === 'DELETE' && delSesMatch) {
      const ses = state.sessions.get(decodeURIComponent(delSesMatch[1]));
      if (ses && ses.user_id === userId) {
        ses.revoked = true;
      }
      return jsonRes({ success: true, data: { revoked: true } });
    }

    return jsonRes({ success: false, error: { code: 'NOT_FOUND' } }, 404);
  };
}

describe('Milestone v2.6.0 — Pure CLI Argument Parser & Secret Resolver', () => {
  it('parses commands, flags, repeatable --env, and -- child arguments accurately', () => {
    const parsed = parseCliArgs([
      'run',
      '--env',
      'DB_PASS=rp://prod-db/password',
      '--env=OTP=rp://github/totp',
      '--env-file',
      '.env.template',
      '--mask',
      '--',
      'node',
      '-e',
      'console.log(process.env.DB_PASS)',
    ]);

    expect(parsed.command).toBe('run');
    expect(parsed.flags.env).toEqual(['DB_PASS=rp://prod-db/password', 'OTP=rp://github/totp']);
    expect(parsed.flags.envFile).toBe('.env.template');
    expect(parsed.flags.mask).toBe(true);
    expect(parsed.commandArgs).toEqual(['node', '-e', 'console.log(process.env.DB_PASS)']);

    expect(parseCliArgs(['--version']).command).toBe('version');
    expect(parseCliArgs(['--help']).command).toBe('help');
    expect(formatCliVersion()).toContain(APP_VERSION);
    expect(formatCliHelp()).toContain('rpctl ssh-agent');
    expect(formatCliHelp()).toContain('rpctl gen');

    // v2.6.1: --url alias, gen command & --fingerprint flag
    const genParsed = parseCliArgs(['gen', '-l', '32']);
    expect(genParsed.command).toBe('gen');
    expect(genParsed.flags.length).toBe(32);

    const urlAlias = parseCliArgs(['unlock', '--url', 'https://vault.example.com', '-u', 'alice']);
    expect(urlAlias.flags.instance).toBe('https://vault.example.com');

    const shareFp = parseCliArgs(['share', 'github', '--to', 'bob', '--fingerprint', 'AA:BB:CC']);
    expect(shareFp.flags.fingerprint).toBe('AA:BB:CC');
  });

  it('rejects unknown commands, invalid flags, and invalid --permissions / --ttl values', () => {
    expect(() => parseCliArgs(['bogus-cmd'])).toThrow(/Unknown command/);
    expect(() => parseCliArgs(['get', 'github', '--nope'])).toThrow(/Unknown option/);
    expect(() => parseCliArgs(['share', 'github', '--to', 'bob', '--permissions', 'admin'])).toThrow(/read.*write/);
    expect(() => parseCliArgs(['unlock', '--ttl', '0'])).toThrow(/positive number/);
    expect(() => parseCliArgs(['get', '--field'])).toThrow(/Missing value/);
  });

  it('resolves items cleanly, excludes trashed items, and reports ambiguous matches', () => {
    const items = buildSampleItems();
    expect(resolveVaultItem(items, 'item-github-111111').id).toBe('item-github-111111');
    expect(resolveVaultItem(items, 'item-proddb').id).toBe('item-proddb-222222');
    expect(resolveVaultItem(items, 'github:alice@revolt.dev').id).toBe('item-github-111111');
    expect(resolveVaultItem(items, 'bastion.revolt.internal').id).toBe('item-aws-333333');
    expect(() => resolveVaultItem(items, 'OldService')).toThrow(/No active vault item/);

    const duplicateItems: VaultItem[] = [
      ...items,
      { ...items[0], id: 'item-github-second', account: 'work@revolt.dev' },
    ];
    expect(() => resolveVaultItem(duplicateItems, 'GitHub')).toThrow(/Multiple vault items/);
  });

  it('extracts TOTP codes, standard fields, custom fields, and resolves rp:// environments safely', async () => {
    const items = buildSampleItems();
    const totp = await extractItemField(items[0], { totp: true, timestampSeconds: 59 });
    expect(totp.value).toMatch(/^\d{6}$/);
    expect(totp.isTotp).toBe(true);

    const custom = await extractItemField(items[1], { field: 'custom:webhook_secret' });
    expect(custom.value).toBe('whsec_test_987654321');

    expect(parseSecretUri('rp://prod-db/password')).toEqual({ itemQuery: 'prod-db', field: 'password' });
    expect(() => parseSecretUri('https://not-rp')).toThrow(/rp:\/\//);

    const template = parseEnvTemplateFile(`
      # Comment line
      export DB_PASS="rp://prod-db/password"
      AWS_TOKEN='rp://aws-prod/api_token'
      STATIC_VAL=hello
    `);
    expect(template).toEqual({
      DB_PASS: 'rp://prod-db/password',
      AWS_TOKEN: 'rp://aws-prod/api_token',
      STATIC_VAL: 'hello',
    });

    const envResult = await resolveEnvironmentSecrets({
      baseEnv: {
        REVOLT_PASS_MASTER_PASSWORD: 'must-never-leak-to-child',
        REVOLT_PASS_SESSION_TOKEN: 'tok_secret_strip_me',
        GITHUB_OTP: 'rp://github/totp',
        NORMAL_VAR: 'keep-me',
      },
      templateEntries: template,
      envFlags: ['HOOK=rp://prod-db/custom:webhook_secret'],
      items,
    });

    expect(envResult.childEnv.REVOLT_PASS_MASTER_PASSWORD).toBeUndefined();
    expect(envResult.childEnv.REVOLT_PASS_SESSION_TOKEN).toBeUndefined();
    expect(envResult.childEnv.DB_PASS).toBe('SuperSecretDbPassword!99');
    expect(envResult.childEnv.AWS_TOKEN).toBe('aws_live_token_abcdef12345');
    expect(envResult.childEnv.HOOK).toBe('whsec_test_987654321');
    expect(envResult.childEnv.GITHUB_OTP).toMatch(/^\d{6}$/);
    expect(envResult.childEnv.NORMAL_VAR).toBe('keep-me');

    const redacted = redactSecrets(
      'Connecting with SuperSecretDbPassword!99 and aws_live_token_abcdef12345',
      envResult.resolvedSecrets
    );
    expect(redacted).toBe('Connecting with [REDACTED:rpctl] and [REDACTED:rpctl]');
  });

  it('extracts all polymorphic item fields (card, note, identity, server_key) and validates error branches', async () => {
    const now = Date.now();
    const cardItem: VaultItem = {
      id: 'item-card-1',
      type: 'card',
      name: 'CorpVisa',
      issuer: 'Visa',
      account: 'Alice',
      secret: '',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      card_data: { card_number: '4111-2222-3333-4444', cvv: '789', pin: '4321' },
      created_at: now,
      updated_at: now,
    };
    const noteItem: VaultItem = {
      id: 'item-note-1',
      type: 'note',
      name: 'OpsNote',
      issuer: 'Notes',
      account: '',
      secret: '',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      note_data: { content_markdown: 'Recovery checklist' },
      created_at: now,
      updated_at: now,
    };
    const idItem: VaultItem = {
      id: 'item-id-1',
      type: 'identity',
      name: 'Passport',
      issuer: 'Gov',
      account: 'alice@revolt.dev',
      secret: '',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      identity_data: { id_number: 'ID-998877', passport_number: 'PASS-12345', email: 'alice@revolt.dev' },
      created_at: now,
      updated_at: now,
    };
    const keyItem: VaultItem = {
      id: 'item-key-1',
      type: 'server_key',
      name: 'BareSsh',
      issuer: 'SSH',
      account: 'root',
      secret: '',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      server_key_data: {
        host: 'ssh.example.internal',
        username: 'root',
        private_key: '-----BEGIN PRIVATE KEY-----\nMOCK\n-----END PRIVATE KEY-----',
        public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMOCK',
        passphrase: 'inner-pass',
      },
      created_at: now,
      updated_at: now,
    };

    expect((await extractItemField(cardItem)).value).toBe('4111-2222-3333-4444');
    expect((await extractItemField(cardItem, { field: 'cvv' })).value).toBe('789');
    expect((await extractItemField(cardItem, { field: 'pin' })).value).toBe('4321');
    expect((await extractItemField(noteItem)).value).toBe('Recovery checklist');
    expect((await extractItemField(idItem)).value).toBe('ID-998877');
    expect((await extractItemField(idItem, { field: 'passport_number' })).value).toBe('PASS-12345');
    expect((await extractItemField(idItem, { field: 'email' })).value).toBe('alice@revolt.dev');
    expect((await extractItemField(keyItem)).value).toContain('BEGIN PRIVATE KEY');
    expect((await extractItemField(keyItem, { field: 'public_key' })).value).toContain('ssh-ed25519');
    expect((await extractItemField(keyItem, { field: 'passphrase' })).value).toBe('inner-pass');
    expect((await extractItemField(keyItem, { field: 'host' })).value).toBe('ssh.example.internal');
    expect((await extractItemField(keyItem, { field: 'username' })).value).toBe('root');

    await expect(extractItemField(noteItem, { field: 'totp' })).rejects.toThrow(/does not contain a TOTP/);
    await expect(extractItemField(noteItem, { field: 'custom:missing' })).rejects.toThrow(/Custom field/);
    await expect(extractItemField(noteItem, { field: 'nonexistent_field' })).rejects.toThrow(/Unsupported field/);
    await expect(extractItemField(noteItem, { field: 'password' })).rejects.toThrow(/empty or unavailable/);
  });

  it('encrypts, decrypts, and manages E2EE folders cleanly with format/IV validation', async () => {
    const masterKey = await deriveMasterKeyDirect('FolderTest!2026', generateSalt(), {
      algorithm: 'pbkdf2',
      iterations: 1000,
    });
    const encrypted = await encryptFolderName('Finance', masterKey);
    expect(await decryptFolderName(encrypted, masterKey)).toBe('Finance');

    await expect(decryptFolderName('missing-colon', masterKey)).rejects.toThrow(/Invalid encrypted folder/);
    await expect(decryptFolderName('AAAA:BBBB', masterKey)).rejects.toThrow(/Invalid encrypted folder IV/);

    const records = await decryptFolderRecords(
      [
        { id: 'fld_1', encrypted_name: encrypted, created_at: 1700000000 },
        { id: 'fld_bad', encrypted_name: 'corrupt', created_at: 1700000001 },
      ],
      'usr_1',
      masterKey
    );
    expect(records).toHaveLength(1);
    expect(records[0].name).toBe('Finance');

    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const urlStr = typeof input === 'string' ? input : input.toString();
        const method = init?.method || 'GET';
        if (method === 'GET' && urlStr.endsWith('/api/folders')) {
          return new Response(
            JSON.stringify({
              success: true,
              data: { folders: [{ id: 'fld_1', user_id: 'usr_1', encrypted_name: encrypted, created_at: 1700000000 }] },
            }),
            { status: 200 }
          );
        }
        if (method === 'POST' && urlStr.endsWith('/api/folders')) {
          const body = JSON.parse(String(init?.body || '{}')) as { encrypted_name: string };
          return new Response(
            JSON.stringify({
              success: true,
              data: { folder: { id: 'fld_2', user_id: 'usr_1', encrypted_name: body.encrypted_name, created_at: 1700000002 } },
            }),
            { status: 201 }
          );
        }
        if (method === 'DELETE' && urlStr.includes('/api/folders/fld_2')) {
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        return new Response(null, { status: 404 });
      }) as typeof fetch;

      const userCfg = {
        user_id: 'usr_1',
        username: 'alice',
        kdf_salt: 'salt',
        session_token: 'tok_1',
        auto_lock_minutes: 5,
        clipboard_clear_seconds: 45,
      };
      const fetched = await fetchRemoteFolders(userCfg, masterKey, 'https://pass.example.com');
      expect(fetched?.folders[0].name).toBe('Finance');

      const created = await createRemoteFolder(userCfg, 'Infra', masterKey, 'https://pass.example.com');
      expect(created?.folder.name).toBe('Infra');

      expect(await deleteRemoteFolder(userCfg, 'fld_2', 'https://pass.example.com')).toBe(true);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

describe('Milestone v2.6.0 — End-to-End rpctl CLI, ADR-020 Sync, ECDH Sharing & Child Process Injection', () => {
  async function setupMockServer() {
    const aliceSalt = generateSalt();
    const bobSalt = generateSalt();
    const aliceKey = await deriveMasterKeyDirect('AliceMaster!2026', aliceSalt, {
      algorithm: 'argon2id',
      iterations: 3,
    });
    const bobKey = await deriveMasterKeyDirect('BobMaster!2026', bobSalt, {
      algorithm: 'argon2id',
      iterations: 3,
    });

    const aliceAuthHash = await hashToken(await deriveAuthKey(aliceKey));
    const bobAuthHash = await hashToken(await deriveAuthKey(bobKey));

    const bobEcdh = await generateUserECDHKeyPair();
    const bobPubSpki = await exportECDHPublicKey(bobEcdh.publicKey);
    const bobWrappedPriv = await wrapECDHPrivateKey(bobEcdh.privateKey, bobKey, bobEcdh.publicKey);

    const encFolderName = await encryptFolderName('Engineering', aliceKey);
    const aliceItems = buildSampleItems('fld_eng_1');
    const encAliceVault = await encryptVault(aliceItems, aliceKey, 1);
    const encBobVault = await encryptVault([], bobKey, 1);

    const state: MockServerState = {
      users: new Map([
        [
          'usr_alice',
          {
            id: 'usr_alice',
            username: 'alice',
            kdf_salt: bytesToBase64(aliceSalt),
            kdf_algorithm: 'argon2id',
            auth_verifier_hash: aliceAuthHash,
          },
        ],
        [
          'usr_bob',
          {
            id: 'usr_bob',
            username: 'bob',
            kdf_salt: bytesToBase64(bobSalt),
            kdf_algorithm: 'argon2id',
            auth_verifier_hash: bobAuthHash,
            ecdh_public_key: bobPubSpki,
            wrapped_ecdh_private_key: JSON.stringify(bobWrappedPriv),
          },
        ],
      ]),
      vaults: new Map([
        [
          'usr_alice',
          {
            encrypted_blob: encAliceVault.encryptedBlob,
            iv: encAliceVault.iv,
            version: 1,
            updated_at: encAliceVault.updatedAt,
          },
        ],
        [
          'usr_bob',
          {
            encrypted_blob: encBobVault.encryptedBlob,
            iv: encBobVault.iv,
            version: 1,
            updated_at: encBobVault.updatedAt,
          },
        ],
      ]),
      folders: new Map([
        [
          'usr_alice',
          [{ id: 'fld_eng_1', user_id: 'usr_alice', encrypted_name: encFolderName, created_at: 1700000000 }],
        ],
      ]),
      sessions: new Map(),
      sharedItems: [],
      rotationCount: 0,
    };

    return { state, fetchImpl: createMockWorkerFetch(state), aliceKey, bobKey };
  }

  it('completes full Zero-Knowledge lifecycle: unlock, status, list, get, sync (sliding token + dirty push), share (ECDH P-384), run (--mask), TTL expiry, and lock --revoke', async () => {
    const { state, fetchImpl, aliceKey } = await setupMockServer();
    const aliceHome = createTempDir();
    const bobHome = createTempDir();
    const aliceKeychain = new InMemoryKeychainAdapter();
    const bobKeychain = new InMemoryKeychainAdapter();
    const clipboard = createMockClipboard();
    let currentTime = 1_796_000_000_000;

    // 1. Reject insecure HTTP remote URL
    const badIo = createCaptureIo();
    const badCode = await runCli(
      ['unlock', '--instance', 'http://insecure.example.com', '--username', 'alice'],
      {
        io: badIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {},
        readPassword: async () => 'AliceMaster!2026',
      }
    );
    expect(badCode).toBe(1);
    expect(badIo.getStderr()).toContain('Insecure instance URL');

    // 2. Unlock Alice cleanly over HTTPS with ADR-020 verifier
    const unlockIo = createCaptureIo();
    const unlockCode = await runCli(
      ['unlock', '--instance', 'https://pass.example.com', '--username', 'alice', '--ttl', '10', '--json'],
      {
        io: unlockIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {},
        now: () => currentTime,
        readPassword: async () => 'AliceMaster!2026',
      }
    );
    expect(unlockCode).toBe(0);
    const unlockJson = JSON.parse(unlockIo.getStdout()) as { status: string; item_count: number; folder_count: number };
    expect(unlockJson.status).toBe('unlocked');
    expect(unlockJson.item_count).toBe(3);
    expect(unlockJson.folder_count).toBe(1);

    // Verify encrypted cli-vault.json contains ZERO plaintext secrets or session tokens
    const rawDiskCache = fs.readFileSync(getCliVaultCachePath(aliceHome), 'utf8');
    expect(rawDiskCache).not.toContain('SuperSecretDbPassword!99');
    expect(rawDiskCache).not.toContain('JBSWY3DPEHPK3PXP');
    expect(rawDiskCache).not.toContain('tok_alice');

    // 3. Status & List (with decrypted E2EE folder filtering)
    const statusIo = createCaptureIo();
    expect(
      await runCli(['status', '--json'], {
        io: statusIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(0);
    expect(JSON.parse(statusIo.getStdout()).locked).toBe(false);

    const listIo = createCaptureIo();
    expect(
      await runCli(['list', '--folder', 'Engineering', '--json'], {
        io: listIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(0);
    const listed = JSON.parse(listIo.getStdout()) as { items: Array<{ name: string; folder: string }> };
    expect(listed.items).toHaveLength(2);
    expect(listed.items[0].folder).toBe('Engineering');

    // 4. Get (--raw TOTP + interactive clipboard with 45s auto-clear)
    const totpIo = createCaptureIo();
    expect(
      await runCli(['get', 'github', '--totp', '--raw'], {
        io: totpIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(0);
    expect(totpIo.getStdout().trim()).toMatch(/^\d{6}$/);

    const clipIo = createCaptureIo();
    expect(
      await runCli(['get', 'prod-db', '--clip-ttl', '45'], {
        io: clipIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        clipboard,
        homeDir: aliceHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(0);
    expect(clipboard.lastSecret).toBe('SuperSecretDbPassword!99');
    expect(clipboard.lastTtl).toBe(45);

    // 5. Sync (304 Not Modified + sliding X-New-Session-Token rotation, then dirty push)
    const syncIo1 = createCaptureIo();
    expect(
      await runCli(['sync', '--json'], {
        io: syncIo1.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(0);
    expect(JSON.parse(syncIo1.getStdout()).action).toBe('up_to_date');

    // Simulate a dirty local modification and push via rpctl sync
    const localCache = loadCliVaultCache(aliceHome);
    expect(localCache).not.toBeNull();
    if (localCache) {
      const updatedItems = [
        ...buildSampleItems('fld_eng_1'),
        {
          id: 'item-new-cli-555555',
          type: 'note' as const,
          name: 'DeployRunbook',
          issuer: 'Ops',
          account: 'ops',
          secret: '',
          digits: 6 as const,
          period: 30,
          algorithm: 'SHA1' as const,
          note_data: { content_markdown: 'Always run tests before deploy' },
          created_at: currentTime,
          updated_at: currentTime,
        },
      ];
      const reEncrypted = await encryptVault(updatedItems, aliceKey, 2);
      saveCliVaultCache(aliceHome, {
        ...localCache,
        encrypted_blob: reEncrypted.encryptedBlob,
        iv: reEncrypted.iv,
        sync_status: 'dirty',
      });
    }

    const syncIo2 = createCaptureIo();
    expect(
      await runCli(['sync', '--json'], {
        io: syncIo2.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(0);
    const syncResult2 = JSON.parse(syncIo2.getStdout()) as { action: string; version: number };
    expect(syncResult2.action).toBe('pushed');
    expect(syncResult2.version).toBe(2);
    expect(state.vaults.get('usr_alice')?.version).toBe(2);

    // 6. Share GitHub TOTP from Alice -> Bob via ADR-014 ECDH P-384 and verify Bob decrypts in RAM
    const shareIo = createCaptureIo();
    expect(
      await runCli(['share', 'github', '--to', '@bob', '--permissions', 'read', '--json'], {
        io: shareIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(0);
    const shareData = JSON.parse(shareIo.getStdout()) as {
      shared_item_id: string;
      recipient: string;
      recipient_fingerprint: string;
    };
    expect(shareData.recipient).toBe('bob');
    expect(shareData.recipient_fingerprint).toMatch(/^([0-9A-F]{4}:){7}[0-9A-F]{4}$/);

    // Bob unlocks and lists --shared to verify end-to-end ECDH decryption
    const bobUnlockIo = createCaptureIo();
    expect(
      await runCli(['unlock', '--instance', 'https://pass.example.com', '--username', 'bob'], {
        io: bobUnlockIo.io,
        fetchImpl,
        keychain: bobKeychain,
        homeDir: bobHome,
        env: {},
        now: () => currentTime,
        readPassword: async () => 'BobMaster!2026',
      })
    ).toBe(0);

    const bobSharedIo = createCaptureIo();
    expect(
      await runCli(['list', '--shared', '--json'], {
        io: bobSharedIo.io,
        fetchImpl,
        keychain: bobKeychain,
        homeDir: bobHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(0);
    const bobShared = JSON.parse(bobSharedIo.getStdout()) as {
      items: Array<{ name: string; shared_from: string }>;
    };
    expect(bobShared.items).toHaveLength(1);
    expect(bobShared.items[0].name).toBe('GitHub');
    expect(bobShared.items[0].shared_from).toBe('alice');

    // 7. Ephemeral child process secret injection (`rpctl run --mask -- node -e ...`)
    const templatePath = path.join(aliceHome, 'env.template');
    fs.writeFileSync(templatePath, 'DB_PASSWORD=rp://prod-db/password\n', 'utf8');

    const runIo = createCaptureIo();
    const childCode = await runCli(
      [
        'run',
        '--env-file',
        templatePath,
        '--env',
        'AWS_TOKEN=rp://aws-prod/api_token',
        '--mask',
        '--',
        process.execPath,
        '-e',
        'process.stdout.write(JSON.stringify({ len: (process.env.DB_PASSWORD || "").length, hasMaster: Boolean(process.env.REVOLT_PASS_MASTER_PASSWORD), leak: process.env.DB_PASSWORD + "|" + process.env.AWS_TOKEN }))',
      ],
      {
        io: runIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {
          ...process.env,
          REVOLT_PASS_MASTER_PASSWORD: 'AliceMaster!2026',
        },
        now: () => currentTime,
      }
    );
    expect(childCode).toBe(0);
    expect(runIo.getStdout()).toContain('"len":24');
    expect(runIo.getStdout()).toContain('"hasMaster":false');
    expect(runIo.getStdout()).toContain('[REDACTED:rpctl]|[REDACTED:rpctl]');
    expect(runIo.getStdout()).not.toContain('SuperSecretDbPassword!99');
    expect(runIo.getStdout()).not.toContain('aws_live_token_abcdef12345');

    // 8. Ephemeral keychain TTL expiration auto-locks and purges session
    currentTime += 11 * 60 * 1000; // advance past 10m TTL
    const expiredIo = createCaptureIo();
    expect(
      await runCli(['get', 'github', '--raw'], {
        io: expiredIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(1);
    expect(expiredIo.getStderr()).toContain('Vault is locked or session expired');

    // 9. Headless CI one-shot mode via REVOLT_PASS_MASTER_PASSWORD when keychain is locked
    const ciIo = createCaptureIo();
    expect(
      await runCli(['get', 'aws-prod', '--raw'], {
        io: ciIo.io,
        fetchImpl,
        keychain: aliceKeychain,
        homeDir: aliceHome,
        env: {
          REVOLT_PASS_MASTER_PASSWORD: 'AliceMaster!2026',
          REVOLT_PASS_INSTANCE: 'https://pass.example.com',
          REVOLT_PASS_USERNAME: 'alice',
        },
        now: () => currentTime,
      })
    ).toBe(0);
    expect(ciIo.getStdout().trim()).toBe('aws_live_token_abcdef12345');

    // 10. Explicit `rpctl lock --revoke` revokes remote session and clears keychain
    const lockIo = createCaptureIo();
    expect(
      await runCli(['lock', '--revoke', '--json'], {
        io: lockIo.io,
        fetchImpl,
        keychain: bobKeychain,
        homeDir: bobHome,
        env: {},
        now: () => currentTime,
      })
    ).toBe(0);
    const lockJson = JSON.parse(lockIo.getStdout()) as { status: string; revoked_remotely: boolean };
    expect(lockJson.status).toBe('locked');
    expect(lockJson.revoked_remotely).toBe(true);
  });
});
