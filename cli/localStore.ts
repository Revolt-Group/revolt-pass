/**
 * Encrypted Local Vault Cache Store for `rpctl` CLI (Milestone v2.6.0 / ADR-021).
 * Persists ONLY Zero-Knowledge encrypted vault metadata (`~/.revolt-pass/cli-vault.json`, 0o600).
 * Never persists MasterKey, auth_key, session_token, or plaintext items on disk.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { EncryptedCliVaultCache } from '../src/lib/cli/remoteClient.ts';

export const DEFAULT_CLI_DIR_NAME = '.revolt-pass';
export const CLI_VAULT_CACHE_FILENAME = 'cli-vault.json';

export function resolveCliHomeDir(customDir?: string, env: Record<string, string | undefined> = process.env): string {
  if (customDir && customDir.trim()) {
    return path.resolve(customDir.trim());
  }
  const fromEnv = env.REVOLT_PASS_HOME?.trim();
  if (fromEnv) {
    return path.resolve(fromEnv);
  }
  return path.join(os.homedir(), DEFAULT_CLI_DIR_NAME);
}

export function getCliVaultCachePath(homeDir: string): string {
  return path.join(homeDir, CLI_VAULT_CACHE_FILENAME);
}

export function ensurePrivateDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(dirPath, 0o700);
    } catch {
      // Best-effort on filesystems that ignore POSIX modes
    }
  }
}

export function loadCliVaultCache(homeDir: string): EncryptedCliVaultCache | null {
  const filePath = getCliVaultCachePath(homeDir);
  if (!fs.existsSync(filePath)) {
    return null;
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  const parsed = JSON.parse(raw) as Partial<EncryptedCliVaultCache>;
  if (
    parsed.schema_version !== 1 ||
    !parsed.instance_url ||
    !parsed.user_id ||
    !parsed.username ||
    !parsed.encrypted_blob ||
    !parsed.iv
  ) {
    throw new Error(`Corrupted encrypted CLI vault cache at ${filePath}. Run "rpctl unlock" to refresh.`);
  }

  return parsed as EncryptedCliVaultCache;
}

/**
 * Atomically writes the Zero-Knowledge encrypted vault cache with restrictive 0o600 permissions.
 */
export function saveCliVaultCache(homeDir: string, cache: EncryptedCliVaultCache): void {
  ensurePrivateDir(homeDir);
  const filePath = getCliVaultCachePath(homeDir);
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;

  const serialized = JSON.stringify(cache, null, 2);
  fs.writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      // Best-effort
    }
  }

  fs.renameSync(tmpPath, filePath);
}
