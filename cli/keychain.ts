/**
 * Cross-Platform OS Keychain Custody for Ephemeral `rpctl` CLI Sessions (ADR-021).
 * Zero external native npm dependencies:
 * - Windows: Win32 Credential Manager (`Advapi32.dll` CredWriteW/CredReadW/CredDeleteW) via stdin PowerShell
 * - macOS: `/usr/bin/security -i` interactive stdin mode (never passes secret in argv)
 * - Linux: Freedesktop Secret Service via `secret-tool` (GNOME Keyring / KDE Wallet) reading secret via stdin
 *
 * Security Invariants:
 * - Secrets NEVER appear in process command-line arguments (`argv`).
 * - Every read strictly enforces `expires_at` TTL and auto-deletes expired entries.
 * - Temporary raw MasterKey buffers are overwritten with zeros (`fill(0)`) immediately after import/export.
 */

import { spawnSync } from 'node:child_process';
import { base64ToBytes, bytesToBase64 } from '../src/lib/crypto/vault.ts';

export const CLI_KEYCHAIN_SERVICE = 'revolt-pass-cli';
export const DEFAULT_SESSION_TTL_MINUTES = 30;

export interface KeychainAdapter {
  readonly backendName: string;
  setSecret(service: string, account: string, secret: string): Promise<void>;
  getSecret(service: string, account: string): Promise<string | null>;
  deleteSecret(service: string, account: string): Promise<boolean>;
}

/**
 * Deterministic in-memory keychain adapter for automated unit & integration testing.
 */
export class InMemoryKeychainAdapter implements KeychainAdapter {
  public readonly backendName = 'in-memory';
  private readonly store = new Map<string, string>();

  public async setSecret(service: string, account: string, secret: string): Promise<void> {
    this.store.set(`${service}::${account}`, secret);
  }

  public async getSecret(service: string, account: string): Promise<string | null> {
    return this.store.get(`${service}::${account}`) ?? null;
  }

  public async deleteSecret(service: string, account: string): Promise<boolean> {
    return this.store.delete(`${service}::${account}`);
  }
}

function sanitizeKeychainToken(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9._:@-]/g, '_');
}

function encodePowerShellCommand(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
}

function buildWindowsCredManagerScript(mode: 'set' | 'get' | 'delete', targetName: string): string {
  const safeTarget = targetName.replace(/'/g, "''");
  const csharp = `using System;
using System.Runtime.InteropServices;
using System.Text;
public static class RevoltCredMan {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  private struct CREDENTIAL {
    public uint Flags;
    public uint Type;
    public string TargetName;
    public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
    public uint CredentialBlobSize;
    public IntPtr CredentialBlob;
    public uint Persist;
    public uint AttributeCount;
    public IntPtr Attributes;
    public string TargetAlias;
    public string UserName;
  }
  [DllImport("Advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern bool CredWrite([In] ref CREDENTIAL userCredential, [In] uint flags);
  [DllImport("Advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern bool CredRead(string target, uint type, uint reservedFlag, out IntPtr credentialPtr);
  [DllImport("Advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern bool CredDelete(string target, uint type, uint flags);
  [DllImport("Advapi32.dll", SetLastError = true)]
  private static extern void CredFree([In] IntPtr cred);
  public static void Write(string target, string secret) {
    byte[] blob = Encoding.UTF8.GetBytes(secret);
    IntPtr ptr = Marshal.AllocCoTaskMem(blob.Length);
    try {
      Marshal.Copy(blob, 0, ptr, blob.Length);
      CREDENTIAL cred = new CREDENTIAL();
      cred.Type = 1;
      cred.TargetName = target;
      cred.UserName = "rpctl";
      cred.CredentialBlob = ptr;
      cred.CredentialBlobSize = (uint)blob.Length;
      cred.Persist = 2;
      if (!CredWrite(ref cred, 0)) {
        throw new InvalidOperationException("CredWriteW failed with Win32 error " + Marshal.GetLastWin32Error());
      }
    } finally {
      Array.Clear(blob, 0, blob.Length);
      Marshal.FreeCoTaskMem(ptr);
    }
  }
  public static string Read(string target) {
    IntPtr credPtr;
    if (!CredRead(target, 1, 0, out credPtr)) {
      return null;
    }
    try {
      CREDENTIAL cred = (CREDENTIAL)Marshal.PtrToStructure(credPtr, typeof(CREDENTIAL));
      if (cred.CredentialBlob == IntPtr.Zero || cred.CredentialBlobSize == 0) {
        return "";
      }
      byte[] blob = new byte[cred.CredentialBlobSize];
      Marshal.Copy(cred.CredentialBlob, blob, 0, (int)cred.CredentialBlobSize);
      string result = Encoding.UTF8.GetString(blob);
      Array.Clear(blob, 0, blob.Length);
      return result;
    } finally {
      CredFree(credPtr);
    }
  }
  public static bool Delete(string target) {
    return CredDelete(target, 1, 0);
  }
}`;

  const preamble = [
    `$ErrorActionPreference = 'Stop'`,
    `$ProgressPreference = 'SilentlyContinue'`,
    `[Console]::InputEncoding = [System.Text.Encoding]::UTF8`,
    `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`,
    `$code = @'\n${csharp}\n'@`,
    `Add-Type -TypeDefinition $code -Language CSharp`,
  ];

  if (mode === 'set') {
    return [
      ...preamble,
      `$secret = [Console]::In.ReadToEnd()`,
      `[RevoltCredMan]::Write('${safeTarget}', $secret)`,
      `[Console]::Out.Write('OK')`,
    ].join('\n');
  }

  if (mode === 'get') {
    return [
      ...preamble,
      `$val = [RevoltCredMan]::Read('${safeTarget}')`,
      `if ($null -ne $val) { [Console]::Out.Write($val) }`,
    ].join('\n');
  }

  return [
    ...preamble,
    `$deleted = [RevoltCredMan]::Delete('${safeTarget}')`,
    `if ($deleted) { [Console]::Out.Write('1') } else { [Console]::Out.Write('0') }`,
  ].join('\n');
}

/**
 * Native OS Keychain adapter supporting Windows Credential Manager,
 * macOS Keychain, and Linux Freedesktop Secret Service.
 */
export class OsKeychainAdapter implements KeychainAdapter {
  public readonly backendName: string;
  private readonly platform: NodeJS.Platform;

  constructor(platform: NodeJS.Platform = process.platform) {
    this.platform = platform;
    if (platform === 'win32') {
      this.backendName = 'Windows Credential Manager';
    } else if (platform === 'darwin') {
      this.backendName = 'macOS Keychain';
    } else {
      this.backendName = 'Linux Secret Service (secret-tool)';
    }
  }

  public async setSecret(service: string, account: string, secret: string): Promise<void> {
    const safeService = sanitizeKeychainToken(service);
    const safeAccount = sanitizeKeychainToken(account);

    if (this.platform === 'win32') {
      const target = `${safeService}:${safeAccount}`;
      const encoded = encodePowerShellCommand(buildWindowsCredManagerScript('set', target));
      const res = spawnSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
        {
          input: secret,
          encoding: 'utf8',
          windowsHide: true,
        }
      );
      if (res.status !== 0 || res.stdout.trim() !== 'OK') {
        throw new Error(
          `Windows Credential Manager write failed: ${res.stderr?.trim() || res.stdout?.trim() || 'unknown error'}`
        );
      }
      return;
    }

    if (this.platform === 'darwin') {
      const hexSecret = Buffer.from(secret, 'utf8').toString('hex');
      const interactiveCmd = `add-generic-password -U -s "${safeService}" -a "${safeAccount}" -X "${hexSecret}"\n`;
      const res = spawnSync('/usr/bin/security', ['-i'], {
        input: interactiveCmd,
        encoding: 'utf8',
      });
      if (res.status !== 0) {
        throw new Error(`macOS Keychain write failed: ${res.stderr?.trim() || 'unknown error'}`);
      }
      return;
    }

    const res = spawnSync(
      'secret-tool',
      [
        'store',
        '--label=Revolt Pass CLI Session',
        'service',
        safeService,
        'account',
        safeAccount,
      ],
      {
        input: secret,
        encoding: 'utf8',
      }
    );
    if (res.status !== 0) {
      throw new Error(
        `Linux Secret Service (secret-tool) write failed: ${res.stderr?.trim() || 'ensure libsecret-tools is installed'}`
      );
    }
  }

  public async getSecret(service: string, account: string): Promise<string | null> {
    const safeService = sanitizeKeychainToken(service);
    const safeAccount = sanitizeKeychainToken(account);

    if (this.platform === 'win32') {
      const target = `${safeService}:${safeAccount}`;
      const encoded = encodePowerShellCommand(buildWindowsCredManagerScript('get', target));
      const res = spawnSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
        {
          encoding: 'utf8',
          windowsHide: true,
        }
      );
      if (res.status !== 0 || !res.stdout) return null;
      return res.stdout;
    }

    if (this.platform === 'darwin') {
      const res = spawnSync(
        '/usr/bin/security',
        ['find-generic-password', '-s', safeService, '-a', safeAccount, '-w'],
        { encoding: 'utf8' }
      );
      if (res.status !== 0 || !res.stdout) return null;
      const raw = res.stdout.trim();
      if (/^[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0) {
        return Buffer.from(raw, 'hex').toString('utf8');
      }
      return raw;
    }

    const res = spawnSync(
      'secret-tool',
      ['lookup', 'service', safeService, 'account', safeAccount],
      { encoding: 'utf8' }
    );
    if (res.status !== 0 || !res.stdout) return null;
    return res.stdout;
  }

  public async deleteSecret(service: string, account: string): Promise<boolean> {
    const safeService = sanitizeKeychainToken(service);
    const safeAccount = sanitizeKeychainToken(account);

    if (this.platform === 'win32') {
      const target = `${safeService}:${safeAccount}`;
      const encoded = encodePowerShellCommand(buildWindowsCredManagerScript('delete', target));
      const res = spawnSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
        {
          encoding: 'utf8',
          windowsHide: true,
        }
      );
      return res.status === 0 && res.stdout.trim() === '1';
    }

    if (this.platform === 'darwin') {
      const res = spawnSync(
        '/usr/bin/security',
        ['delete-generic-password', '-s', safeService, '-a', safeAccount],
        { encoding: 'utf8' }
      );
      return res.status === 0;
    }

    const res = spawnSync(
      'secret-tool',
      ['clear', 'service', safeService, 'account', safeAccount],
      { encoding: 'utf8' }
    );
    return res.status === 0;
  }
}

interface KeychainSessionEnvelope {
  v: 1;
  user_id: string;
  master_key_b64: string;
  session_token: string;
  unlocked_at: number;
  expires_at: number;
}

export interface UnlockedCliSession {
  userId: string;
  masterKey: CryptoKey;
  sessionToken: string;
  unlockedAt: number;
  expiresAt: number;
}

/**
 * Exports the active MasterKey + ADR-020 session token into an ephemeral TTL-bound
 * envelope stored exclusively in the OS Keychain, wiping temporary raw key buffers.
 */
export async function saveUnlockedSession(
  keychain: KeychainAdapter,
  params: {
    userId: string;
    masterKey: CryptoKey;
    sessionToken: string;
    ttlMinutes?: number;
    nowMs?: number;
    expiresAt?: number;
  }
): Promise<{ unlockedAt: number; expiresAt: number }> {
  const nowMs = params.nowMs ?? Date.now();
  const ttlMinutes = params.ttlMinutes ?? DEFAULT_SESSION_TTL_MINUTES;
  const expiresAt = params.expiresAt ?? nowMs + Math.round(ttlMinutes * 60 * 1000);

  const rawBuffer = await crypto.subtle.exportKey('raw', params.masterKey);
  const rawBytes = new Uint8Array(rawBuffer);

  try {
    const envelope: KeychainSessionEnvelope = {
      v: 1,
      user_id: params.userId,
      master_key_b64: bytesToBase64(rawBytes),
      session_token: params.sessionToken,
      unlocked_at: nowMs,
      expires_at: expiresAt,
    };

    await keychain.setSecret(CLI_KEYCHAIN_SERVICE, params.userId, JSON.stringify(envelope));
    return { unlockedAt: nowMs, expiresAt };
  } finally {
    rawBytes.fill(0);
  }
}

/**
 * Loads the active unlocked CLI session from OS Keychain, enforcing ephemeral TTL.
 * If expired or corrupted, automatically purges the keychain entry and returns `null`.
 */
export async function loadUnlockedSession(
  keychain: KeychainAdapter,
  userId: string,
  nowMs = Date.now()
): Promise<UnlockedCliSession | null> {
  const rawJson = await keychain.getSecret(CLI_KEYCHAIN_SERVICE, userId);
  if (!rawJson) return null;

  let envelope: Partial<KeychainSessionEnvelope>;
  try {
    envelope = JSON.parse(rawJson) as Partial<KeychainSessionEnvelope>;
  } catch {
    await keychain.deleteSecret(CLI_KEYCHAIN_SERVICE, userId);
    return null;
  }

  if (
    envelope.v !== 1 ||
    envelope.user_id !== userId ||
    !envelope.master_key_b64 ||
    !envelope.session_token ||
    typeof envelope.expires_at !== 'number'
  ) {
    await keychain.deleteSecret(CLI_KEYCHAIN_SERVICE, userId);
    return null;
  }

  // Strict ephemeral TTL check: purge expired keychain entries automatically
  if (nowMs >= envelope.expires_at) {
    await keychain.deleteSecret(CLI_KEYCHAIN_SERVICE, userId);
    return null;
  }

  const rawBytes = base64ToBytes(envelope.master_key_b64);
  try {
    const masterKey = await crypto.subtle.importKey(
      'raw',
      rawBytes as unknown as BufferSource,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
    );

    return {
      userId,
      masterKey,
      sessionToken: envelope.session_token,
      unlockedAt: envelope.unlocked_at ?? nowMs,
      expiresAt: envelope.expires_at,
    };
  } finally {
    rawBytes.fill(0);
  }
}

/**
 * Updates the sliding `X-New-Session-Token` inside an active OS Keychain session
 * while preserving the original ephemeral `expires_at` deadline.
 */
export async function updateUnlockedSessionToken(
  keychain: KeychainAdapter,
  session: UnlockedCliSession,
  newSessionToken: string
): Promise<void> {
  if (!newSessionToken || newSessionToken === session.sessionToken) return;
  await saveUnlockedSession(keychain, {
    userId: session.userId,
    masterKey: session.masterKey,
    sessionToken: newSessionToken,
    nowMs: session.unlockedAt,
    expiresAt: session.expiresAt,
  });
}

export async function clearUnlockedSession(
  keychain: KeychainAdapter,
  userId: string
): Promise<boolean> {
  return keychain.deleteSecret(CLI_KEYCHAIN_SERVICE, userId);
}
