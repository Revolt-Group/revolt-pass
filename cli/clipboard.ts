/**
 * Cross-Platform OS Clipboard Writer with Automatic SHA-256-Verified Purge (ADR-021).
 * Never passes plaintext secrets in CLI arguments (`argv`); pipes via stdin and spawns
 * a detached background cleaner passing ONLY the SHA-256 digest of the copied secret.
 */

import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';

export const DEFAULT_CLI_CLIPBOARD_TTL_SECONDS = 45;

export interface ClipboardAdapter {
  copySecret(secret: string, autoClearSeconds: number): Promise<void>;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function writeClipboardSync(text: string, platform: NodeJS.Platform): void {
  if (platform === 'win32') {
    const res = spawnSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        '[Console]::InputEncoding = [System.Text.Encoding]::UTF8; [Console]::In.ReadToEnd() | Set-Clipboard',
      ],
      { input: text, encoding: 'utf8', windowsHide: true }
    );
    if (res.status !== 0) {
      throw new Error(`Failed to copy to Windows clipboard: ${res.stderr?.trim() || 'unknown error'}`);
    }
    return;
  }

  if (platform === 'darwin') {
    const res = spawnSync('pbcopy', [], { input: text, encoding: 'utf8' });
    if (res.status !== 0) {
      throw new Error(`Failed to copy to macOS clipboard: ${res.stderr?.trim() || 'pbcopy failed'}`);
    }
    return;
  }

  // Linux: try Wayland wl-copy, then X11 xclip, then xsel
  const attempts: Array<[string, string[]]> = [
    ['wl-copy', []],
    ['xclip', ['-selection', 'clipboard']],
    ['xsel', ['--clipboard', '--input']],
  ];
  for (const [cmd, args] of attempts) {
    const res = spawnSync(cmd, args, { input: text, encoding: 'utf8' });
    if (res.status === 0) return;
  }
  throw new Error('No supported Linux clipboard utility found (install wl-copy, xclip, or xsel, or use --raw).');
}

function scheduleDetachedClipboardClear(expectedSha256: string, ttlSeconds: number, platform: NodeJS.Platform): void {
  if (ttlSeconds <= 0) return;

  const delayMs = Math.round(ttlSeconds * 1000);
  const cleanerScript = `
    const crypto = require('node:crypto');
    const { spawnSync } = require('node:child_process');
    const expected = process.env.RPCTL_CLIP_SHA256 || '';
    const platform = process.env.RPCTL_CLIP_PLATFORM || process.platform;
    setTimeout(() => {
      try {
        let current = '';
        if (platform === 'win32') {
          const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-Clipboard -Raw'], { encoding: 'utf8', windowsHide: true });
          current = (r.stdout || '').replace(/\\r?\\n$/, '');
        } else if (platform === 'darwin') {
          const r = spawnSync('pbpaste', [], { encoding: 'utf8' });
          current = r.stdout || '';
        } else {
          for (const [c, a] of [['wl-paste', ['--no-newline']], ['xclip', ['-selection', 'clipboard', '-o']], ['xsel', ['--clipboard', '--output']]]) {
            const r = spawnSync(c, a, { encoding: 'utf8' });
            if (r.status === 0) { current = r.stdout || ''; break; }
          }
        }
        const actual = crypto.createHash('sha256').update(current, 'utf8').digest('hex');
        if (actual === expected) {
          if (platform === 'win32') {
            spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Set-Clipboard -Value $null'], { windowsHide: true });
          } else if (platform === 'darwin') {
            spawnSync('pbcopy', [], { input: '' });
          } else {
            for (const [c, a] of [['wl-copy', ['--clear']], ['xclip', ['-selection', 'clipboard']], ['xsel', ['--clipboard', '--clear']]]) {
              const r = spawnSync(c, a, { input: '' });
              if (r.status === 0) break;
            }
          }
        }
      } catch {}
    }, ${delayMs});
  `;

  try {
    const child = spawn(process.execPath, ['-e', cleanerScript], {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
      env: {
        ...process.env,
        RPCTL_CLIP_SHA256: expectedSha256,
        RPCTL_CLIP_PLATFORM: platform,
      },
    });
    child.unref();
  } catch {
    // Non-fatal if background cleaner cannot be detached
  }
}

export class OsClipboardAdapter implements ClipboardAdapter {
  private readonly platform: NodeJS.Platform;

  constructor(platform: NodeJS.Platform = process.platform) {
    this.platform = platform;
  }

  public async copySecret(
    secret: string,
    autoClearSeconds = DEFAULT_CLI_CLIPBOARD_TTL_SECONDS
  ): Promise<void> {
    writeClipboardSync(secret, this.platform);
    const digest = sha256Hex(secret);
    scheduleDetachedClipboardClear(digest, autoClearSeconds, this.platform);
  }
}
