// @vitest-environment node

import crypto from 'node:crypto';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, afterEach } from 'vitest';
import {
  SSH_AGENTC_REQUEST_IDENTITIES,
  SSH_AGENT_FAILURE,
  SSH_AGENT_IDENTITIES_ANSWER,
  SSH_AGENT_RSA_SHA2_256,
  SSH_AGENT_RSA_SHA2_512,
  SSH_AGENT_SIGN_RESPONSE,
  SSH_AGENT_SUCCESS,
  SshFrameDecoder,
  SshWireReader,
  SshWireWriter,
  decodeIdentitiesAnswer,
  decodeSignResponse,
  encodeLockMessage,
  encodeSignRequest,
  frameSshAgentMessage,
} from '../src/lib/cli/sshWire.ts';
import { loadSshIdentityFromVaultItem, wipeSshIdentity } from './sshKeyCrypto.ts';
import { SshAgentServer, queryAgentIdentities } from './sshAgentServer.ts';
import { runCli } from './app.ts';
import type { VaultItem } from '../src/types/vault.ts';

const activeServers: SshAgentServer[] = [];

afterEach(async () => {
  while (activeServers.length > 0) {
    const srv = activeServers.pop();
    if (srv) {
      await srv.stop();
    }
  }
});

function createTestSocketPath(): string {
  const id = crypto.randomUUID().slice(0, 12);
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\rpctl-ssh-test-${id}`;
  }
  return path.join(os.tmpdir(), `rpctl-ssh-test-${id}.sock`);
}

async function sendAgentFrame(
  socketPath: string,
  frame: Uint8Array
): Promise<{ type: number; payload: Uint8Array }> {
  return new Promise((resolve, reject) => {
    const decoder = new SshFrameDecoder();
    const socket = net.connect(socketPath);
    socket.on('connect', () => {
      socket.write(frame);
    });
    socket.on('data', (chunk: Buffer) => {
      try {
        const frames = decoder.push(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
        if (frames.length > 0) {
          socket.end();
          resolve(frames[0]);
        }
      } catch (err) {
        socket.destroy();
        reject(err);
      }
    });
    socket.on('error', reject);
  });
}

/**
 * Constructs a genuine `-----BEGIN OPENSSH PRIVATE KEY-----` Ed25519 key fixture
 * directly from a Node.js-generated Ed25519 key pair to test the OpenSSH binary parser.
 */
function buildOpenSshEd25519PrivateKeyPem(comment: string): {
  pem: string;
  publicKeyObject: crypto.KeyObject;
} {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const privJwk = privateKey.export({ format: 'jwk' });
  const pubBytes = Buffer.from(privJwk.x || '', 'base64url');
  const seedBytes = Buffer.from(privJwk.d || '', 'base64url');
  const privAndPub64 = Buffer.concat([seedBytes, pubBytes]);

  const pubBlob = new SshWireWriter()
    .writeString('ssh-ed25519')
    .writeBytes(new Uint8Array(pubBytes))
    .toUint8Array();

  const privSectionWriter = new SshWireWriter()
    .writeUint32(0x11223344)
    .writeUint32(0x11223344)
    .writeString('ssh-ed25519')
    .writeBytes(new Uint8Array(pubBytes))
    .writeBytes(new Uint8Array(privAndPub64))
    .writeString(comment);

  const rawPrivUnpadded = privSectionWriter.toUint8Array();
  const padLen = 8 - (rawPrivUnpadded.byteLength % 8);
  const paddedPriv = new Uint8Array(rawPrivUnpadded.byteLength + padLen);
  paddedPriv.set(rawPrivUnpadded, 0);
  for (let i = 0; i < padLen; i++) {
    paddedPriv[rawPrivUnpadded.byteLength + i] = i + 1;
  }

  const magic = new TextEncoder().encode('openssh-key-v1\0');
  const body = new SshWireWriter()
    .writeRawBytes(magic)
    .writeString('none')
    .writeString('none')
    .writeBytes(new Uint8Array(0))
    .writeUint32(1)
    .writeBytes(pubBlob)
    .writeBytes(paddedPriv)
    .toUint8Array();

  const b64 = Buffer.from(body).toString('base64');
  const wrapped = b64.match(/.{1,70}/g)?.join('\n') || b64;
  return {
    pem: `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrapped}\n-----END OPENSSH PRIVATE KEY-----\n`,
    publicKeyObject: publicKey,
  };
}

function makeServerKeyItem(
  id: string,
  name: string,
  privateKeyPem: string,
  passphrase?: string
): VaultItem {
  const now = Date.now();
  return {
    id,
    type: 'server_key',
    name,
    issuer: 'ProdSSH',
    account: 'ops',
    secret: '',
    digits: 6,
    period: 30,
    algorithm: 'SHA1',
    server_key_data: {
      host: `${name}.internal`,
      port: 22,
      username: 'ops',
      private_key: privateKeyPem,
      passphrase,
    },
    created_at: now,
    updated_at: now,
  };
}

function sshEcdsaSigToIeeeP1363(sshSigBlob: Uint8Array, coordLen: number): Buffer {
  const reader = new SshWireReader(sshSigBlob);
  const rRaw = reader.readBytes();
  const sRaw = reader.readBytes();

  const norm = (b: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < b.byteLength && b[start] === 0) start += 1;
    const trimmed = b.subarray(start);
    const out = new Uint8Array(coordLen);
    out.set(trimmed, coordLen - trimmed.byteLength);
    return out;
  };

  return Buffer.concat([norm(rRaw), norm(sRaw)]);
}

describe('Milestone v2.6.0 — OpenSSH Wire Protocol Codec & Streaming Decoder', () => {
  it('encodes mpint with positive sign padding and decodes fragmented/coalesced frames safely', () => {
    const writer = new SshWireWriter()
      .writeMpint(new Uint8Array([0x00, 0x00]))
      .writeMpint(new Uint8Array([0x7f, 0x01]))
      .writeMpint(new Uint8Array([0x80, 0x01]));
    const reader = new SshWireReader(writer.toUint8Array());

    expect(Array.from(reader.readBytes())).toEqual([]);
    expect(Array.from(reader.readBytes())).toEqual([0x7f, 0x01]);
    expect(Array.from(reader.readBytes())).toEqual([0x00, 0x80, 0x01]);

    const f1 = frameSshAgentMessage(SSH_AGENTC_REQUEST_IDENTITIES);
    const f2 = encodeLockMessage('secret-lock', false);
    const combined = new Uint8Array(f1.byteLength + f2.byteLength);
    combined.set(f1, 0);
    combined.set(f2, f1.byteLength);

    // Feed byte by byte to verify streaming accumulator
    const decoder = new SshFrameDecoder();
    const out: Array<{ type: number; payload: Uint8Array }> = [];
    for (let i = 0; i < combined.byteLength; i++) {
      out.push(...decoder.push(combined.subarray(i, i + 1)));
    }
    expect(out).toHaveLength(2);
    expect(out[0].type).toBe(SSH_AGENTC_REQUEST_IDENTITIES);
    expect(out[1].type).toBe(22);

    // Reject oversized frame (> 256 KiB DoS protection)
    const oversizedHeader = new Uint8Array(5);
    new DataView(oversizedHeader.buffer).setUint32(0, 512 * 1024, false);
    expect(() => decoder.push(oversizedHeader)).toThrow(/out of bounds/);
  });
});

describe('Milestone v2.6.0 — Live Zero-Knowledge OpenSSH Agent Server', () => {
  it('serves and cryptographically signs Ed25519 (OpenSSH format), ECDSA P-256/P-384, and passphrase-encrypted RSA-2048 keys over a real OS IPC socket', async () => {
    const edOpenSsh = buildOpenSshEd25519PrivateKeyPem('bastion-ed25519');
    const ec256 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const ec384 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

    const ec256Pem = ec256.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const ec384Pem = ec384.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const rsaEncryptedPem = rsa.privateKey
      .export({
        type: 'pkcs8',
        format: 'pem',
        cipher: 'aes-256-cbc',
        passphrase: 'rsa-inner-passphrase',
      })
      .toString();

    const items: VaultItem[] = [
      makeServerKeyItem('sk-ed25519', 'bastion-ed25519', edOpenSsh.pem),
      makeServerKeyItem('sk-ec256', 'web-ec256', ec256Pem),
      makeServerKeyItem('sk-ec384', 'db-ec384', ec384Pem),
      makeServerKeyItem('sk-rsa', 'legacy-rsa', rsaEncryptedPem, 'rsa-inner-passphrase'),
    ];

    const socketPath = createTestSocketPath();
    const agent = new SshAgentServer({ socketPath, ttlMs: 60_000 });
    activeServers.push(agent);

    const loadRes = await agent.loadFromVaultItems(items);
    expect(loadRes.loaded).toBe(4);
    expect(loadRes.skipped).toBe(0);
    await agent.start();

    // 1. Query identities via client helper & CLI subcommands
    const queried = await queryAgentIdentities(socketPath);
    expect(queried).toHaveLength(4);
    expect(queried.map((q) => q.keyType)).toEqual([
      'ssh-ed25519',
      'ecdsa-sha2-nistp256',
      'ecdsa-sha2-nistp384',
      'ssh-rsa',
    ]);
    for (const q of queried) {
      expect(q.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]+$/);
    }

    let cliStatusOut = '';
    const statusCode = await runCli(['ssh-agent', 'status', '--socket', socketPath, '--json'], {
      io: {
        stdout: (t) => { cliStatusOut += t; },
        stderr: () => undefined,
      },
      env: {},
    });
    expect(statusCode).toBe(0);
    expect(JSON.parse(cliStatusOut)).toEqual({ running: true, socket: socketPath, key_count: 4 });

    let cliListOut = '';
    const listCode = await runCli(['ssh-agent', 'list-keys', '--socket', socketPath, '--json'], {
      io: {
        stdout: (t) => { cliListOut += t; },
        stderr: () => undefined,
      },
      env: {},
    });
    expect(listCode).toBe(0);
    expect(JSON.parse(cliListOut)).toHaveLength(4);

    // 2. Cryptographically verify real challenge signatures for all 4 key types
    const challenge = new TextEncoder().encode('revolt-pass-ssh-session-challenge-2026');

    // 2a. Ed25519 (parsed from OPENSSH PRIVATE KEY)
    const edSignRes = await sendAgentFrame(socketPath, encodeSignRequest(queried[0].keyBlob, challenge, 0));
    expect(edSignRes.type).toBe(SSH_AGENT_SIGN_RESPONSE);
    const edDecoded = decodeSignResponse(edSignRes.payload);
    expect(edDecoded.algorithm).toBe('ssh-ed25519');
    expect(
      crypto.verify(null, Buffer.from(challenge), edOpenSsh.publicKeyObject, Buffer.from(edDecoded.signature))
    ).toBe(true);

    // 2b. ECDSA P-256
    const ec256Res = await sendAgentFrame(socketPath, encodeSignRequest(queried[1].keyBlob, challenge, 0));
    expect(ec256Res.type).toBe(SSH_AGENT_SIGN_RESPONSE);
    const ec256Decoded = decodeSignResponse(ec256Res.payload);
    expect(ec256Decoded.algorithm).toBe('ecdsa-sha2-nistp256');
    expect(
      crypto.verify(
        'sha256',
        Buffer.from(challenge),
        { key: ec256.publicKey, dsaEncoding: 'ieee-p1363' },
        sshEcdsaSigToIeeeP1363(ec256Decoded.signature, 32)
      )
    ).toBe(true);

    // 2c. ECDSA P-384
    const ec384Res = await sendAgentFrame(socketPath, encodeSignRequest(queried[2].keyBlob, challenge, 0));
    expect(ec384Res.type).toBe(SSH_AGENT_SIGN_RESPONSE);
    const ec384Decoded = decodeSignResponse(ec384Res.payload);
    expect(ec384Decoded.algorithm).toBe('ecdsa-sha2-nistp384');
    expect(
      crypto.verify(
        'sha384',
        Buffer.from(challenge),
        { key: ec384.publicKey, dsaEncoding: 'ieee-p1363' },
        sshEcdsaSigToIeeeP1363(ec384Decoded.signature, 48)
      )
    ).toBe(true);

    // 2d. RSA SHA2-256 & SHA2-512 (from passphrase-encrypted PKCS#8 PEM)
    const rsa256Res = await sendAgentFrame(
      socketPath,
      encodeSignRequest(queried[3].keyBlob, challenge, SSH_AGENT_RSA_SHA2_256)
    );
    const rsa256Decoded = decodeSignResponse(rsa256Res.payload);
    expect(rsa256Decoded.algorithm).toBe('rsa-sha2-256');
    expect(
      crypto.verify('sha256', Buffer.from(challenge), rsa.publicKey, Buffer.from(rsa256Decoded.signature))
    ).toBe(true);

    const rsa512Res = await sendAgentFrame(
      socketPath,
      encodeSignRequest(queried[3].keyBlob, challenge, SSH_AGENT_RSA_SHA2_512)
    );
    const rsa512Decoded = decodeSignResponse(rsa512Res.payload);
    expect(rsa512Decoded.algorithm).toBe('rsa-sha2-512');
    expect(
      crypto.verify('sha512', Buffer.from(challenge), rsa.publicKey, Buffer.from(rsa512Decoded.signature))
    ).toBe(true);

    // 3. SSH_AGENTC_LOCK / SSH_AGENTC_UNLOCK cycle
    const lockRes = await sendAgentFrame(socketPath, encodeLockMessage('lock-pass-123', false));
    expect(lockRes.type).toBe(SSH_AGENT_SUCCESS);
    expect(agent.isLocked).toBe(true);

    const lockedIds = await sendAgentFrame(socketPath, frameSshAgentMessage(SSH_AGENTC_REQUEST_IDENTITIES));
    expect(lockedIds.type).toBe(SSH_AGENT_IDENTITIES_ANSWER);
    expect(decodeIdentitiesAnswer(lockedIds.payload)).toHaveLength(0);

    const lockedSign = await sendAgentFrame(socketPath, encodeSignRequest(queried[0].keyBlob, challenge, 0));
    expect(lockedSign.type).toBe(SSH_AGENT_FAILURE);

    const badUnlock = await sendAgentFrame(socketPath, encodeLockMessage('wrong-pass', true));
    expect(badUnlock.type).toBe(SSH_AGENT_FAILURE);

    const goodUnlock = await sendAgentFrame(socketPath, encodeLockMessage('lock-pass-123', true));
    expect(goodUnlock.type).toBe(SSH_AGENT_SUCCESS);
    expect(agent.isLocked).toBe(false);
    expect((await queryAgentIdentities(socketPath)).length).toBe(4);
  });

  it('enforces interactive --confirm denial, idle auto-lock TTL, and RAM buffer zeroization', async () => {
    const edOpenSsh = buildOpenSshEd25519PrivateKeyPem('confirm-key');
    const item = makeServerKeyItem('sk-confirm', 'confirm-key', edOpenSsh.pem);

    // Verify RAM buffer zeroization directly on LoadedSshIdentity
    const rawIdentity = await loadSshIdentityFromVaultItem(item);
    expect(rawIdentity).not.toBeNull();
    if (rawIdentity) {
      const tracked = [...rawIdentity.sensitiveBuffers];
      expect(tracked.length).toBeGreaterThan(0);
      expect(tracked.some((buf) => buf.some((b) => b !== 0))).toBe(true);
      wipeSshIdentity(rawIdentity);
      expect(rawIdentity.privateKey).toBeNull();
      expect(tracked.every((buf) => buf.every((b) => b === 0))).toBe(true);
    }

    // Verify --confirm callback rejecting signing & idle auto-lock wiping RAM
    let autoLocked = false;
    let allowSign = false;
    const socketPath = createTestSocketPath();
    const agent = new SshAgentServer({
      socketPath,
      ttlMs: 120,
      confirmSign: () => allowSign,
      onAutoLock: () => { autoLocked = true; },
    });
    activeServers.push(agent);

    await agent.loadFromVaultItems([item]);
    await agent.start();

    const ids = await queryAgentIdentities(socketPath);
    expect(ids).toHaveLength(1);

    const challenge = new TextEncoder().encode('confirm-test');
    const deniedRes = await sendAgentFrame(socketPath, encodeSignRequest(ids[0].keyBlob, challenge, 0));
    expect(deniedRes.type).toBe(SSH_AGENT_FAILURE);

    allowSign = true;
    const approvedRes = await sendAgentFrame(socketPath, encodeSignRequest(ids[0].keyBlob, challenge, 0));
    expect(approvedRes.type).toBe(SSH_AGENT_SIGN_RESPONSE);

    // Wait for idle auto-lock timer to fire and verify RAM purge
    await new Promise((resolve) => setTimeout(resolve, 220));
    expect(autoLocked).toBe(true);
    expect(agent.isLocked).toBe(true);
    expect(agent.keyCount).toBe(0);
  });
});
