/**
 * Ephemeral Environment Secret Injector Process Runner (`rpctl run -- <command>`).
 * Spawns child processes directly (`shell: false`) with decrypted secrets passed
 * strictly in process memory — zero `.env` files written to disk.
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { redactSecrets } from '../src/lib/cli/resolver.ts';

export interface RunInjectedProcessOptions {
  command: string;
  args: readonly string[];
  childEnv: Record<string, string>;
  secretsToMask: readonly string[];
  maskOutput: boolean;
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
}

/**
 * Resolves `.cmd`/`.bat` shims on Windows (e.g. `npm`, `pnpm`, `npx`) when spawning
 * with `shell: false`. Returns `{ cmd, args }` ready for `child_process.spawn`.
 */
function resolveSpawnTarget(
  command: string,
  args: readonly string[],
  env: Record<string, string>,
  platform: NodeJS.Platform = process.platform
): { cmd: string; args: string[]; windowsVerbatimArguments?: boolean } {
  if (platform !== 'win32') {
    return { cmd: command, args: [...args] };
  }

  const ext = path.extname(command).toLowerCase();
  let resolved = command;

  if (!ext && !command.includes('\\') && !command.includes('/')) {
    const pathVar = env.PATH || env.Path || process.env.PATH || process.env.Path || '';
    const dirs = pathVar.split(path.delimiter).filter(Boolean);
    const exts = ['.exe', '.cmd', '.bat'];
    outer: for (const dir of dirs) {
      for (const candidateExt of exts) {
        const candidate = path.join(dir, `${command}${candidateExt}`);
        if (fs.existsSync(candidate)) {
          resolved = candidate;
          break outer;
        }
      }
    }
  }

  const resolvedExt = path.extname(resolved).toLowerCase();
  if (resolvedExt === '.cmd' || resolvedExt === '.bat') {
    const quoteForCmd = (val: string): string => {
      if (val === '') return '""';
      const escaped = val.replace(/"/g, '""').replace(/([&|<>^%!])/g, '^$1');
      return /[\s"]/u.test(val) ? `"${escaped}"` : escaped;
    };
    const comspec = env.ComSpec || process.env.ComSpec || 'cmd.exe';
    const cmdLine = [quoteForCmd(resolved), ...args.map(quoteForCmd)].join(' ');
    return {
      cmd: comspec,
      args: ['/d', '/s', '/c', `"${cmdLine}"`],
      windowsVerbatimArguments: true,
    };
  }

  return { cmd: resolved, args: [...args] };
}

/**
 * Sliding holdback stream redactor so secrets split across chunk boundaries
 * are still masked reliably before emission.
 */
function createMaskingEmitter(
  emit: (chunk: string) => void,
  secrets: readonly string[]
): { push: (chunk: string) => void; flush: () => void } {
  const maxSecretLen = secrets.reduce((max, s) => Math.max(max, s.length), 0);
  const holdback = Math.max(0, maxSecretLen - 1);
  let pending = '';

  return {
    push(chunk: string) {
      if (holdback === 0) {
        emit(chunk);
        return;
      }
      const redacted = redactSecrets(pending + chunk, secrets);
      if (redacted.length > holdback) {
        const safeCut = redacted.length - holdback;
        emit(redacted.slice(0, safeCut));
        pending = redacted.slice(safeCut);
      } else {
        pending = redacted;
      }
    },
    flush() {
      if (pending.length > 0) {
        emit(redactSecrets(pending, secrets));
        pending = '';
      }
    },
  };
}

/**
 * Executes a child command with injected ephemeral secrets in memory, forwards signals,
 * optionally redacts secrets from piped stdout/stderr (`--mask`), and purges references on exit.
 */
export async function runCommandWithSecrets(
  options: RunInjectedProcessOptions
): Promise<number> {
  const mutableEnv: Record<string, string> = { ...options.childEnv };
  const mutableSecrets = [...options.secretsToMask];

  const usePipedIo = options.maskOutput || Boolean(options.stdout) || Boolean(options.stderr);
  const writeStdout = options.stdout ?? ((text: string) => { process.stdout.write(text); });
  const writeStderr = options.stderr ?? ((text: string) => { process.stderr.write(text); });
  const target = resolveSpawnTarget(options.command, options.args, mutableEnv);

  try {
    return await new Promise<number>((resolve, reject) => {
      const child = spawn(target.cmd, target.args, {
        env: mutableEnv,
        shell: false,
        windowsVerbatimArguments: target.windowsVerbatimArguments,
        stdio: usePipedIo ? ['inherit', 'pipe', 'pipe'] : 'inherit',
      });

      const stdoutMasker = options.maskOutput ? createMaskingEmitter(writeStdout, mutableSecrets) : null;
      const stderrMasker = options.maskOutput ? createMaskingEmitter(writeStderr, mutableSecrets) : null;

      if (usePipedIo) {
        child.stdout?.setEncoding('utf8');
        child.stderr?.setEncoding('utf8');

        child.stdout?.on('data', (chunk: string) => {
          if (stdoutMasker) stdoutMasker.push(chunk);
          else writeStdout(chunk);
        });
        child.stdout?.on('end', () => {
          stdoutMasker?.flush();
        });

        child.stderr?.on('data', (chunk: string) => {
          if (stderrMasker) stderrMasker.push(chunk);
          else writeStderr(chunk);
        });
        child.stderr?.on('end', () => {
          stderrMasker?.flush();
        });
      }

      const forwardSigint = (): void => {
        try {
          child.kill('SIGINT');
        } catch {
          // Ignore if already exited
        }
      };
      const forwardSigterm = (): void => {
        try {
          child.kill('SIGTERM');
        } catch {
          // Ignore if already exited
        }
      };

      process.on('SIGINT', forwardSigint);
      process.on('SIGTERM', forwardSigterm);

      const cleanupListeners = (): void => {
        process.off('SIGINT', forwardSigint);
        process.off('SIGTERM', forwardSigterm);
      };

      child.on('error', (err) => {
        cleanupListeners();
        reject(err);
      });

      child.on('close', (code, signal) => {
        stdoutMasker?.flush();
        stderrMasker?.flush();
        cleanupListeners();
        if (typeof code === 'number') {
          resolve(code);
        } else if (signal) {
          resolve(128);
        } else {
          resolve(1);
        }
      });
    });
  } finally {
    // Purge references to injected secrets immediately on process exit
    for (const key of Object.keys(mutableEnv)) {
      delete mutableEnv[key];
    }
    mutableSecrets.length = 0;
  }
}
