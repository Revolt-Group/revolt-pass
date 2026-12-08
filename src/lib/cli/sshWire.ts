/**
 * Pure OpenSSH Agent Binary Wire Protocol Codec (IETF draft-miller-ssh-agent).
 * Runtime-agnostic Uint8Array/DataView implementation (zero Node.js dependencies).
 */

import { bytesToBase64 } from '../crypto/vault.ts';

// Standard SSH Agent message types (draft-miller-ssh-agent Section 5.1)
export const SSH_AGENT_FAILURE = 5;
export const SSH_AGENT_SUCCESS = 6;
export const SSH_AGENTC_REQUEST_IDENTITIES = 11;
export const SSH_AGENT_IDENTITIES_ANSWER = 12;
export const SSH_AGENTC_SIGN_REQUEST = 13;
export const SSH_AGENT_SIGN_RESPONSE = 14;
export const SSH_AGENTC_LOCK = 22;
export const SSH_AGENTC_UNLOCK = 23;

// Signature flags for RSA (RFC 8332 / draft-miller-ssh-agent Section 4.5.1)
export const SSH_AGENT_RSA_SHA2_256 = 0x02;
export const SSH_AGENT_RSA_SHA2_512 = 0x04;

// Hard frame limit (256 KiB) preventing local socket memory-exhaustion DoS
export const MAX_SSH_AGENT_FRAME_BYTES = 256 * 1024;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Binary writer for SSH wire-format structures (RFC 4251 Section 5).
 */
export class SshWireWriter {
  private chunks: Uint8Array[] = [];
  private totalLength = 0;

  public writeUint8(value: number): this {
    const buf = new Uint8Array(1);
    buf[0] = value & 0xff;
    this.chunks.push(buf);
    this.totalLength += 1;
    return this;
  }

  public writeUint32(value: number): this {
    const buf = new Uint8Array(4);
    const view = new DataView(buf.buffer);
    view.setUint32(0, value >>> 0, false);
    this.chunks.push(buf);
    this.totalLength += 4;
    return this;
  }

  public writeRawBytes(bytes: Uint8Array): this {
    if (bytes.byteLength === 0) return this;
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    this.chunks.push(copy);
    this.totalLength += copy.byteLength;
    return this;
  }

  public writeBytes(bytes: Uint8Array): this {
    this.writeUint32(bytes.byteLength);
    this.writeRawBytes(bytes);
    return this;
  }

  public writeString(text: string): this {
    return this.writeBytes(textEncoder.encode(text));
  }

  /**
   * Encodes an unsigned positive big-endian integer as SSH `mpint` (RFC 4251 Section 5):
   * - Strips leading zero bytes
   * - If value is 0, writes zero-length string
   * - If MSB has bit 7 set (>= 0x80), prepends a single 0x00 byte so it stays positive
   */
  public writeMpint(unsignedBigEndian: Uint8Array): this {
    let start = 0;
    while (start < unsignedBigEndian.byteLength && unsignedBigEndian[start] === 0) {
      start += 1;
    }

    if (start === unsignedBigEndian.byteLength) {
      return this.writeUint32(0);
    }

    const trimmed = unsignedBigEndian.subarray(start);
    if ((trimmed[0] & 0x80) !== 0) {
      const padded = new Uint8Array(trimmed.byteLength + 1);
      padded[0] = 0x00;
      padded.set(trimmed, 1);
      return this.writeBytes(padded);
    }

    return this.writeBytes(trimmed);
  }

  public toUint8Array(): Uint8Array {
    const out = new Uint8Array(this.totalLength);
    let offset = 0;
    for (const chunk of this.chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  }
}

/**
 * Binary reader for SSH wire-format structures (RFC 4251 Section 5).
 */
export class SshWireReader {
  private readonly buffer: Uint8Array;
  private readonly view: DataView;
  private offset = 0;

  constructor(buffer: Uint8Array) {
    this.buffer = buffer;
    this.view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  }

  public get remaining(): number {
    return this.buffer.byteLength - this.offset;
  }

  public readUint8(): number {
    if (this.remaining < 1) {
      throw new Error('Unexpected EOF reading uint8 from SSH wire buffer.');
    }
    const val = this.buffer[this.offset];
    this.offset += 1;
    return val;
  }

  public readUint32(): number {
    if (this.remaining < 4) {
      throw new Error('Unexpected EOF reading uint32 from SSH wire buffer.');
    }
    const val = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return val;
  }

  public readBytes(): Uint8Array {
    const length = this.readUint32();
    if (length > this.remaining) {
      throw new Error(`SSH wire string length ${length} exceeds remaining ${this.remaining} bytes.`);
    }
    const slice = this.buffer.slice(this.offset, this.offset + length);
    this.offset += length;
    return slice;
  }

  public readRaw(length: number): Uint8Array {
    if (length > this.remaining) {
      throw new Error(`Unexpected EOF reading ${length} raw bytes from SSH wire buffer (${this.remaining} remaining).`);
    }
    const slice = this.buffer.slice(this.offset, this.offset + length);
    this.offset += length;
    return slice;
  }

  public readUtf8String(): string {
    return textDecoder.decode(this.readBytes());
  }
}

/**
 * Wraps an SSH Agent message payload (`[uint8 type][payload...]`) with its 4-byte length prefix.
 */
export function frameSshAgentMessage(messageType: number, payload?: Uint8Array): Uint8Array {
  const bodyLen = 1 + (payload ? payload.byteLength : 0);
  const frame = new Uint8Array(4 + bodyLen);
  const view = new DataView(frame.buffer);
  view.setUint32(0, bodyLen, false);
  frame[4] = messageType & 0xff;
  if (payload && payload.byteLength > 0) {
    frame.set(payload, 5);
  }
  return frame;
}

export interface DecodedSshAgentFrame {
  type: number;
  payload: Uint8Array;
}

/**
 * Incremental streaming frame decoder for SSH Agent IPC sockets.
 * Safely handles fragmented or coalesced socket packets and enforces MAX_SSH_AGENT_FRAME_BYTES.
 */
export class SshFrameDecoder {
  private pending: Uint8Array = new Uint8Array(0);
  private readonly maxFrameBytes: number;

  constructor(maxFrameBytes = MAX_SSH_AGENT_FRAME_BYTES) {
    this.maxFrameBytes = maxFrameBytes;
  }

  public push(chunk: Uint8Array): DecodedSshAgentFrame[] {
    if (chunk.byteLength === 0) return [];

    const combined = new Uint8Array(this.pending.byteLength + chunk.byteLength);
    combined.set(this.pending, 0);
    combined.set(chunk, this.pending.byteLength);
    this.pending = combined;

    const frames: DecodedSshAgentFrame[] = [];

    while (this.pending.byteLength >= 4) {
      const view = new DataView(
        this.pending.buffer,
        this.pending.byteOffset,
        this.pending.byteLength
      );
      const frameLen = view.getUint32(0, false);

      if (frameLen === 0 || frameLen > this.maxFrameBytes) {
        this.pending = new Uint8Array(0);
        throw new Error(
          `SSH Agent frame length ${frameLen} out of bounds (max ${this.maxFrameBytes} bytes).`
        );
      }

      if (this.pending.byteLength < 4 + frameLen) {
        break;
      }

      const type = this.pending[4];
      const payload = this.pending.slice(5, 4 + frameLen);
      frames.push({ type, payload });
      this.pending = this.pending.slice(4 + frameLen);
    }

    return frames;
  }

  public reset(): void {
    this.pending.fill(0);
    this.pending = new Uint8Array(0);
  }
}

export interface SshAgentIdentityEntry {
  keyBlob: Uint8Array;
  comment: string;
}

export function encodeIdentitiesAnswer(identities: readonly SshAgentIdentityEntry[]): Uint8Array {
  const writer = new SshWireWriter().writeUint32(identities.length);
  for (const id of identities) {
    writer.writeBytes(id.keyBlob);
    writer.writeString(id.comment);
  }
  return frameSshAgentMessage(SSH_AGENT_IDENTITIES_ANSWER, writer.toUint8Array());
}

export function decodeIdentitiesAnswer(payload: Uint8Array): SshAgentIdentityEntry[] {
  const reader = new SshWireReader(payload);
  const count = reader.readUint32();
  const entries: SshAgentIdentityEntry[] = [];
  for (let i = 0; i < count; i++) {
    const keyBlob = reader.readBytes();
    const comment = reader.readUtf8String();
    entries.push({ keyBlob, comment });
  }
  return entries;
}

export interface DecodedSignRequest {
  keyBlob: Uint8Array;
  data: Uint8Array;
  flags: number;
}

export function encodeSignRequest(
  keyBlob: Uint8Array,
  data: Uint8Array,
  flags = 0
): Uint8Array {
  const writer = new SshWireWriter()
    .writeBytes(keyBlob)
    .writeBytes(data)
    .writeUint32(flags);
  return frameSshAgentMessage(SSH_AGENTC_SIGN_REQUEST, writer.toUint8Array());
}

export function decodeSignRequest(payload: Uint8Array): DecodedSignRequest {
  const reader = new SshWireReader(payload);
  const keyBlob = reader.readBytes();
  const data = reader.readBytes();
  const flags = reader.remaining >= 4 ? reader.readUint32() : 0;
  return { keyBlob, data, flags };
}

export function encodeSignResponse(algorithm: string, rawSignature: Uint8Array): Uint8Array {
  const sigBlob = new SshWireWriter()
    .writeString(algorithm)
    .writeBytes(rawSignature)
    .toUint8Array();
  const body = new SshWireWriter().writeBytes(sigBlob).toUint8Array();
  return frameSshAgentMessage(SSH_AGENT_SIGN_RESPONSE, body);
}

export function decodeSignResponse(payload: Uint8Array): {
  algorithm: string;
  signature: Uint8Array;
} {
  const outer = new SshWireReader(payload);
  const sigBlob = outer.readBytes();
  const inner = new SshWireReader(sigBlob);
  const algorithm = inner.readUtf8String();
  const signature = inner.readBytes();
  return { algorithm, signature };
}

export function encodeLockMessage(passphrase: string, unlock = false): Uint8Array {
  const body = new SshWireWriter().writeString(passphrase).toUint8Array();
  return frameSshAgentMessage(unlock ? SSH_AGENTC_UNLOCK : SSH_AGENTC_LOCK, body);
}

export function decodeLockPassphrase(payload: Uint8Array): string {
  const reader = new SshWireReader(payload);
  return reader.readUtf8String();
}

/**
 * Computes the standard OpenSSH SHA-256 fingerprint (`SHA256:<base64-no-padding>`)
 * from an SSH wire-format public key blob.
 */
export async function computeSshKeyFingerprintSha256(
  publicKeyBlob: Uint8Array
): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', publicKeyBlob as unknown as ArrayBuffer);
  const b64NoPad = bytesToBase64(new Uint8Array(digest)).replace(/=+$/, '');
  return `SHA256:${b64NoPad}`;
}

/**
 * Extracts the algorithm name (e.g. `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`)
 * from an SSH wire-format public key blob.
 */
export function readKeyTypeFromPublicBlob(publicKeyBlob: Uint8Array): string {
  const reader = new SshWireReader(publicKeyBlob);
  return reader.readUtf8String();
}
