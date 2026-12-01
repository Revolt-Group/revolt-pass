/**
 * Ephemeral Environment Secret Injector Process Runner (`rpctl run -- <command>`).
 * Spawns child processes directly (`shell: false`) with decrypted secrets passed
 * strictly in process memory — zero `.env` files written to disk.
 */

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

  try {
    return await new Promise<number>((resolve, reject) => {
      const child = spawn(options.command, [...options.args], {
        env: mutableEnv,
        shell: false,
        stdio: usePipedIo ? ['inherit', 'pipe', 'pipe'] : 'inherit',
      });

      if (usePipedIo) {
        child.stdout?.setEncoding('utf8');
        child.stderr?.setEncoding('utf8');

        child.stdout?.on('data', (chunk: string) => {
          writeStdout(options.maskOutput ? redactSecrets(chunk, mutableSecrets) : chunk);
        });

        child.stderr?.on('data', (chunk: string) => {
          writeStderr(options.maskOutput ? redactSecrets(chunk, mutableSecrets) : chunk);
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
