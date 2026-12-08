/**
 * Zero-Knowledge OpenSSH Agent IPC Server (`rpctl ssh-agent`, Milestone v2.6.0 / ADR-021).
 * Serves `server_key` items from the decrypted vault over a user-restricted OS socket:
 * - POSIX (Linux/macOS): Unix domain socket (`0o600` permissions)
 * - Windows: Native Named Pipe (`\\.\pipe\revolt-pass-ssh-agent-<user>`)
 *
 * Security Guarantees:
 * - Private keys exist strictly in volatile RAM; zero key files written to `~/.ssh/`.
 * - Configurable idle auto-lock (`--ttl`, default 15 min) wipes tracked key buffers on timeout.
 * - Supports `SSH_AGENTC_LOCK` (22) / `SSH_AGENTC_UNLOCK` (23) with salted scrypt + timingSafeEqual.
 * - Optional per-signature interactive confirmation (`--confirm`).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  SSH_AGENTC_LOCK,
  SSH_AGENTC_REQUEST_IDENTITIES,
  SSH_AGENTC_SIGN_REQUEST,
  SSH_AGENTC_UNLOCK,
  SSH_AGENT_FAILURE,
  SSH_AGENT_IDENTITIES_ANSWER,
  SSH_AGENT_SUCCESS,
  SshFrameDecoder,
  computeSshKeyFingerprintSha256,
  decodeIdentitiesAnswer,
  decodeLockPassphrase,
  decodeSignRequest,
  encodeIdentitiesAnswer,
  encodeSignResponse,
  frameSshAgentMessage,
  readKeyTypeFromPublicBlob,
} from '../src/lib/cli/sshWire.ts';
import {
  loadSshIdentityFromVaultItem,
  signSshChallenge,
  wipeSshIdentity,
  type LoadedSshIdentity,
} from './sshKeyCrypto.ts';
import { ensurePrivateDir } from './localStore.ts';
import type { VaultItem } from '../src/types/vault.ts';

export const DEFAULT_SSH_AGENT_TTL_MINUTES = 15;

export function getDefaultSshAgentSocketPath(
  homeDir: string,
  platform: NodeJS.Platform = process.platform,
  env: Record<string, string | undefined> = process.env
): string {
  if (platform === 'win32') {
    const safeUser = os.userInfo().username.replace(/[^a-zA-Z0-9._-]/g, '_');
    return `\\\\.\\pipe\\revolt-pass-ssh-agent-${safeUser}`;
  }
  const runtimeDir = env.XDG_RUNTIME_DIR?.trim();
  if (runtimeDir) {
    return path.join(runtimeDir, 'revolt-pass-ssh.sock');
  }
  return path.join(homeDir, 'rpctl-ssh-agent.sock');
}

export type ConfirmSignCallback = (info: {
  comment: string;
  keyType: string;
  fingerprint: string;
}) => Promise<boolean> | boolean;

export interface SshAgentServerOptions {
  socketPath: string;
  ttlMs?: number;
  confirmSign?: ConfirmSignCallback;
  onAutoLock?: () => void;
}

export interface AgentKeySummary {
  itemId: string;
  keyType: string;
  fingerprint: string;
  comment: string;
}

function blobToMapKey(blob: Uint8Array): string {
  return Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength).toString('base64');
}

export class SshAgentServer {
  private readonly socketPath: string;
  private readonly ttlMs: number;
  private readonly confirmSign?: ConfirmSignCallback;
  private readonly onAutoLock?: () => void;

  private server: net.Server | null = null;
  private readonly identities = new Map<string, LoadedSshIdentity>();
  private locked = false;
  private lockPassphraseSalt: Buffer | null = null;
  private lockPassphraseHash: Buffer | null = null;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  private isListening = false;

  constructor(options: SshAgentServerOptions) {
    this.socketPath = options.socketPath;
    this.ttlMs = options.ttlMs ?? DEFAULT_SSH_AGENT_TTL_MINUTES * 60 * 1000;
    this.confirmSign = options.confirmSign;
    this.onAutoLock = options.onAutoLock;
  }

  public get path(): string {
    return this.socketPath;
  }

  public get isLocked(): boolean {
    return this.locked;
  }

  public get keyCount(): number {
    return this.locked ? 0 : this.identities.size;
  }

  public listLoadedKeys(): AgentKeySummary[] {
    if (this.locked) return [];
    return Array.from(this.identities.values()).map((id) => ({
      itemId: id.itemId,
      keyType: id.keyType,
      fingerprint: id.fingerprint,
      comment: id.comment,
    }));
  }

  /**
   * Loads valid SSH private keys from decrypted `server_key` VaultItems into volatile RAM.
   */
  public async loadFromVaultItems(items: readonly VaultItem[]): Promise<{
    loaded: number;
    skipped: number;
    skippedReasons: string[];
  }> {
    this.wipeAllKeys();
    this.locked = false;

    let loaded = 0;
    let skipped = 0;
    const skippedReasons: string[] = [];

    for (const item of items) {
      if (item.deleted_at || item.type !== 'server_key') continue;
      if (!item.server_key_data?.private_key?.trim()) {
        skipped += 1;
        skippedReasons.push(`${item.name || item.issuer || item.id}: no private_key present`);
        continue;
      }
      try {
        const identity = await loadSshIdentityFromVaultItem(item);
        if (identity) {
          this.identities.set(blobToMapKey(identity.publicKeyBlob), identity);
          loaded += 1;
        } else {
          skipped += 1;
        }
      } catch (err: unknown) {
        skipped += 1;
        const msg = err instanceof Error ? err.message : String(err);
        skippedReasons.push(`${item.name || item.issuer || item.id}: ${msg}`);
      }
    }

    this.resetIdleTimer();
    return { loaded, skipped, skippedReasons };
  }

  public async start(): Promise<void> {
    if (this.isListening) return;

    const isNamedPipe = this.socketPath.startsWith('\\\\.\\pipe\\');
    if (!isNamedPipe) {
      ensurePrivateDir(path.dirname(this.socketPath));
      if (fs.existsSync(this.socketPath)) {
        try {
          fs.unlinkSync(this.socketPath);
        } catch {
          // Best-effort cleanup of stale Unix socket
        }
      }
    }

    this.server = net.createServer((socket) => {
      this.handleConnection(socket);
    });

    await new Promise<void>((resolve, reject) => {
      if (!this.server) {
        reject(new Error('SSH Agent server failed to initialize.'));
        return;
      }
      const onError = (err: Error): void => {
        this.server?.off('listening', onListening);
        reject(err);
      };
      const onListening = (): void => {
        this.server?.off('error', onError);
        this.isListening = true;
        resolve();
      };
      this.server.once('error', onError);
      this.server.once('listening', onListening);
      this.server.listen(this.socketPath);
    });

    if (!isNamedPipe && process.platform !== 'win32') {
      try {
        fs.chmodSync(this.socketPath, 0o600);
      } catch {
        // Best-effort POSIX user-only permissions
      }
    }

    this.resetIdleTimer();
  }

  /**
   * Immediately locks the agent and wipes all private key material from volatile RAM.
   */
  public lockAndPurge(): void {
    this.clearIdleTimer();
    this.locked = true;
    this.lockPassphraseSalt = null;
    this.lockPassphraseHash = null;
    this.wipeAllKeys();
  }

  public async stop(): Promise<void> {
    this.lockAndPurge();

    const activeServer = this.server;
    this.server = null;
    this.isListening = false;

    if (activeServer) {
      await new Promise<void>((resolve) => {
        activeServer.close(() => resolve());
      });
    }

    const isNamedPipe = this.socketPath.startsWith('\\\\.\\pipe\\');
    if (!isNamedPipe && fs.existsSync(this.socketPath)) {
      try {
        fs.unlinkSync(this.socketPath);
      } catch {
        // Best-effort cleanup
      }
    }
  }

  private wipeAllKeys(): void {
    for (const identity of this.identities.values()) {
      wipeSshIdentity(identity);
    }
    this.identities.clear();
  }

  private clearIdleTimer(): void {
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
  }

  private resetIdleTimer(allowWhileLocked = false): void {
    this.clearIdleTimer();
    if (this.ttlMs <= 0 || (this.locked && !allowWhileLocked)) return;
    this.idleTimer = setTimeout(() => {
      this.lockAndPurge();
      this.onAutoLock?.();
    }, this.ttlMs);
    if (typeof this.idleTimer === 'object' && 'unref' in this.idleTimer && typeof this.idleTimer.unref === 'function') {
      this.idleTimer.unref();
    }
  }

  private handleConnection(socket: net.Socket): void {
    const decoder = new SshFrameDecoder();
    let frameQueue: Promise<void> = Promise.resolve();

    socket.on('data', (chunk: Buffer) => {
      const bytes = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      let frames;
      try {
        frames = decoder.push(bytes);
      } catch {
        socket.write(frameSshAgentMessage(SSH_AGENT_FAILURE));
        socket.end();
        return;
      }

      for (const frame of frames) {
        frameQueue = frameQueue.then(async () => {
          try {
            const response = await this.processFrame(frame.type, frame.payload);
            if (!socket.destroyed) {
              socket.write(response);
            }
          } catch {
            if (!socket.destroyed) {
              socket.write(frameSshAgentMessage(SSH_AGENT_FAILURE));
            }
          }
        });
      }
    });

    socket.on('close', () => {
      decoder.reset();
    });

    socket.on('error', () => {
      decoder.reset();
    });
  }

  private async processFrame(type: number, payload: Uint8Array): Promise<Uint8Array> {
    if (type === SSH_AGENTC_REQUEST_IDENTITIES) {
      if (this.locked) {
        return encodeIdentitiesAnswer([]);
      }
      this.resetIdleTimer();
      const entries = Array.from(this.identities.values()).map((id) => ({
        keyBlob: id.publicKeyBlob,
        comment: id.comment,
      }));
      return encodeIdentitiesAnswer(entries);
    }

    if (type === SSH_AGENTC_SIGN_REQUEST) {
      if (this.locked) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }
      const req = decodeSignRequest(payload);
      const identity = this.identities.get(blobToMapKey(req.keyBlob));
      if (!identity || !identity.privateKey) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }

      if (this.confirmSign) {
        const approved = await this.confirmSign({
          comment: identity.comment,
          keyType: identity.keyType,
          fingerprint: identity.fingerprint,
        });
        if (!approved) {
          return frameSshAgentMessage(SSH_AGENT_FAILURE);
        }
      }

      const signed = signSshChallenge(identity, req.data, req.flags);
      this.resetIdleTimer();
      return encodeSignResponse(signed.algorithm, signed.signature);
    }

    if (type === SSH_AGENTC_LOCK) {
      if (this.locked) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }
      const passphrase = decodeLockPassphrase(payload);
      if (!passphrase) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }
      const salt = crypto.randomBytes(16);
      const hash = crypto.scryptSync(passphrase, salt, 32);
      this.lockPassphraseSalt = salt;
      this.lockPassphraseHash = hash;
      this.locked = true;
      // Keep idle RAM-purge timer armed even while locked so private keys are wiped after --ttl
      this.resetIdleTimer(true);
      return frameSshAgentMessage(SSH_AGENT_SUCCESS);
    }

    if (type === SSH_AGENTC_UNLOCK) {
      if (!this.locked || !this.lockPassphraseSalt || !this.lockPassphraseHash) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }
      const passphrase = decodeLockPassphrase(payload);
      const candidate = crypto.scryptSync(passphrase, this.lockPassphraseSalt, 32);
      const valid =
        candidate.byteLength === this.lockPassphraseHash.byteLength &&
        crypto.timingSafeEqual(candidate, this.lockPassphraseHash);
      candidate.fill(0);

      if (!valid) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }

      this.locked = false;
      this.lockPassphraseSalt.fill(0);
      this.lockPassphraseHash.fill(0);
      this.lockPassphraseSalt = null;
      this.lockPassphraseHash = null;
      this.resetIdleTimer();
      return frameSshAgentMessage(SSH_AGENT_SUCCESS);
    }

    return frameSshAgentMessage(SSH_AGENT_FAILURE);
  }
}

export interface QueriedAgentIdentity {
  keyType: string;
  fingerprint: string;
  comment: string;
  keyBlob: Uint8Array;
}

/**
 * Connects to a running OpenSSH Agent socket and sends `SSH_AGENTC_REQUEST_IDENTITIES` (11).
 */
export async function queryAgentIdentities(
  socketPath: string,
  timeoutMs = 2500
): Promise<QueriedAgentIdentity[]> {
  return new Promise<QueriedAgentIdentity[]>((resolve, reject) => {
    const decoder = new SshFrameDecoder();
    const socket = net.connect(socketPath);
    let settled = false;

    const timer: ReturnType<typeof setTimeout> = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
        reject(new Error(`Timed out connecting to SSH Agent socket "${socketPath}".`));
      }
    }, timeoutMs);

    const finish = (err?: Error, result?: QueriedAgentIdentity[]): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.end();
      if (err) {
        reject(err);
      } else {
        resolve(result ?? []);
      }
    };

    socket.on('connect', () => {
      socket.write(frameSshAgentMessage(SSH_AGENTC_REQUEST_IDENTITIES));
    });

    socket.on('data', (chunk: Buffer) => {
      try {
        const frames = decoder.push(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
        for (const frame of frames) {
          if (frame.type !== SSH_AGENT_IDENTITIES_ANSWER) {
            finish(new Error(`Unexpected SSH Agent response type ${frame.type}.`));
            return;
          }
          const entries = decodeIdentitiesAnswer(frame.payload);
          void Promise.all(
            entries.map(async (entry) => ({
              keyType: readKeyTypeFromPublicBlob(entry.keyBlob),
              fingerprint: await computeSshKeyFingerprintSha256(entry.keyBlob),
              comment: entry.comment,
              keyBlob: entry.keyBlob,
            }))
          )
            .then((resolved) => finish(undefined, resolved))
            .catch((e: unknown) => finish(e instanceof Error ? e : new Error(String(e))));
          return;
        }
      } catch (err: unknown) {
        finish(err instanceof Error ? err : new Error(String(err)));
      }
    });

    socket.on('error', (err) => {
      finish(err);
    });
  });
}
