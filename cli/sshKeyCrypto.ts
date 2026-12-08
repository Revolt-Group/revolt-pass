/**
 * SSH Private Key Parser & Challenge Signer for `rpctl ssh-agent` (ADR-021).
 * Zero external dependencies — built purely on Node.js `node:crypto`, `BigInt`, and `sshWire.ts`.
 *
 * Supported Key Formats:
 * - Standard OpenSSH Private Keys (`-----BEGIN OPENSSH PRIVATE KEY-----`, unencrypted `openssh-key-v1`)
 *   for `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `ssh-rsa`
 * - Standard PKCS#8 & Traditional PEM (`PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`)
 *   with optional `passphrase` from `ServerKeyItemData`
 */

import crypto, { type KeyObject, type JsonWebKey } from 'node:crypto';
import { bcryptPbkdf } from './bcryptPbkdf.ts';
import {
  SSH_AGENT_RSA_SHA2_256,
  SSH_AGENT_RSA_SHA2_512,
  SshWireReader,
  SshWireWriter,
  computeSshKeyFingerprintSha256,
} from '../src/lib/cli/sshWire.ts';
import type { VaultItem } from '../src/types/vault.ts';

export type SupportedSshKeyType =
  | 'ssh-ed25519'
  | 'ecdsa-sha2-nistp256'
  | 'ecdsa-sha2-nistp384'
  | 'ecdsa-sha2-nistp521'
  | 'ssh-rsa';

export interface LoadedSshIdentity {
  itemId: string;
  comment: string;
  keyType: SupportedSshKeyType;
  publicKeyBlob: Uint8Array;
  fingerprint: string;
  privateKey: KeyObject | null;
  sensitiveBuffers: Uint8Array[];
}

const OPENSSH_MAGIC = 'openssh-key-v1\0';

function stripLeadingZeros(bytes: Uint8Array): Uint8Array {
  let offset = 0;
  while (offset < bytes.byteLength - 1 && bytes[offset] === 0) {
    offset += 1;
  }
  return bytes.subarray(offset);
}

function padLeft(bytes: Uint8Array, length: number): Uint8Array {
  if (bytes.byteLength === length) return bytes;
  if (bytes.byteLength > length) {
    return bytes.subarray(bytes.byteLength - length);
  }
  const out = new Uint8Array(length);
  out.set(bytes, length - bytes.byteLength);
  return out;
}

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64url');
}

function fromBase64Url(b64url: string): Uint8Array {
  const buf = Buffer.from(b64url, 'base64url');
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  const stripped = stripLeadingZeros(bytes);
  let hex = '';
  for (let i = 0; i < stripped.byteLength; i++) {
    hex += stripped[i].toString(16).padStart(2, '0');
  }
  return hex ? BigInt(`0x${hex}`) : 0n;
}

function bigIntToUnsignedBytes(value: bigint): Uint8Array {
  if (value <= 0n) return new Uint8Array([0]);
  let hex = value.toString(16);
  if (hex.length % 2 === 1) {
    hex = `0${hex}`;
  }
  const buf = Buffer.from(hex, 'hex');
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function getEcCurveMeta(curveName: string): {
  keyType: SupportedSshKeyType;
  jwkCrv: 'P-256' | 'P-384' | 'P-521';
  sshCurve: 'nistp256' | 'nistp384' | 'nistp521';
  coordLen: number;
  hashAlg: 'sha256' | 'sha384' | 'sha512';
} {
  if (curveName === 'nistp256' || curveName === 'P-256' || curveName === 'ecdsa-sha2-nistp256') {
    return {
      keyType: 'ecdsa-sha2-nistp256',
      jwkCrv: 'P-256',
      sshCurve: 'nistp256',
      coordLen: 32,
      hashAlg: 'sha256',
    };
  }
  if (curveName === 'nistp384' || curveName === 'P-384' || curveName === 'ecdsa-sha2-nistp384') {
    return {
      keyType: 'ecdsa-sha2-nistp384',
      jwkCrv: 'P-384',
      sshCurve: 'nistp384',
      coordLen: 48,
      hashAlg: 'sha384',
    };
  }
  if (curveName === 'nistp521' || curveName === 'P-521' || curveName === 'ecdsa-sha2-nistp521') {
    return {
      keyType: 'ecdsa-sha2-nistp521',
      jwkCrv: 'P-521',
      sshCurve: 'nistp521',
      coordLen: 66,
      hashAlg: 'sha512',
    };
  }
  throw new Error(`Unsupported ECDSA curve "${curveName}".`);
}

/**
 * Extracts raw DER/binary payload from a PEM armor block.
 */
function extractPemBase64Bytes(pem: string): Uint8Array {
  const lines = pem
    .trim()
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('-----'));
  const buf = Buffer.from(lines.join(''), 'base64');
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function getOpenSshCipherSpec(cipherName: string): {
  nodeCipher: string;
  keyLen: number;
  ivLen: number;
  tagLen: number;
} {
  switch (cipherName) {
    case 'aes256-ctr':
      return { nodeCipher: 'aes-256-ctr', keyLen: 32, ivLen: 16, tagLen: 0 };
    case 'aes192-ctr':
      return { nodeCipher: 'aes-192-ctr', keyLen: 24, ivLen: 16, tagLen: 0 };
    case 'aes128-ctr':
      return { nodeCipher: 'aes-128-ctr', keyLen: 16, ivLen: 16, tagLen: 0 };
    case 'aes256-cbc':
      return { nodeCipher: 'aes-256-cbc', keyLen: 32, ivLen: 16, tagLen: 0 };
    case 'aes128-cbc':
      return { nodeCipher: 'aes-128-cbc', keyLen: 16, ivLen: 16, tagLen: 0 };
    case 'aes256-gcm@openssh.com':
      return { nodeCipher: 'aes-256-gcm', keyLen: 32, ivLen: 12, tagLen: 16 };
    case 'aes128-gcm@openssh.com':
      return { nodeCipher: 'aes-128-gcm', keyLen: 16, ivLen: 12, tagLen: 16 };
    default:
      throw new Error(`Unsupported OpenSSH private key cipher "${cipherName}".`);
  }
}

/**
 * Parses an `-----BEGIN OPENSSH PRIVATE KEY-----` (`openssh-key-v1`), supporting
 * both unencrypted keys and passphrase-encrypted `bcrypt` + AES-CTR/CBC/GCM keys.
 */
function parseOpenSshPrivateKey(pem: string, passphrase?: string): {
  keyObject: KeyObject;
  keyType: SupportedSshKeyType;
  publicKeyBlob: Uint8Array;
  embeddedComment: string;
  sensitiveBuffers: Uint8Array[];
} {
  const rawBytes = extractPemBase64Bytes(pem);
  const magicBytes = new TextEncoder().encode(OPENSSH_MAGIC);

  if (rawBytes.byteLength < magicBytes.byteLength) {
    throw new Error('Invalid OpenSSH private key: too short.');
  }
  for (let i = 0; i < magicBytes.byteLength; i++) {
    if (rawBytes[i] !== magicBytes[i]) {
      throw new Error('Invalid OpenSSH private key: missing openssh-key-v1 magic header.');
    }
  }

  const reader = new SshWireReader(rawBytes.subarray(magicBytes.byteLength));
  const cipherName = reader.readUtf8String();
  const kdfName = reader.readUtf8String();
  const kdfOptions = reader.readBytes();
  const numKeys = reader.readUint32();

  if (numKeys < 1) {
    throw new Error('OpenSSH private key contains zero keys.');
  }

  const publicKeyBlob = reader.readBytes();
  let privateSection = reader.readBytes();
  const sensitiveBuffers: Uint8Array[] = [rawBytes, privateSection];

  if (cipherName !== 'none' || kdfName !== 'none') {
    if (!passphrase) {
      throw new Error(
        `Encrypted OpenSSH private key (cipher="${cipherName}", kdf="${kdfName}") requires a passphrase in server_key_data.passphrase.`
      );
    }
    if (kdfName !== 'bcrypt') {
      throw new Error(`Unsupported OpenSSH KDF "${kdfName}" (only "bcrypt" is supported).`);
    }

    const kdfReader = new SshWireReader(kdfOptions);
    const salt = kdfReader.readBytes();
    const rounds = kdfReader.readUint32();
    const spec = getOpenSshCipherSpec(cipherName);
    const derived = bcryptPbkdf(passphrase, salt, spec.keyLen + spec.ivLen, rounds);
    const key = derived.subarray(0, spec.keyLen);
    const iv = derived.subarray(spec.keyLen, spec.keyLen + spec.ivLen);

    try {
      if (spec.tagLen > 0) {
        const tag = reader.readRaw(spec.tagLen);
        const decipher = crypto.createDecipheriv(spec.nodeCipher, key, iv) as crypto.DecipherGCM;
        decipher.setAuthTag(tag);
        const decrypted = Buffer.concat([decipher.update(privateSection), decipher.final()]);
        privateSection = new Uint8Array(decrypted.buffer, decrypted.byteOffset, decrypted.byteLength);
      } else {
        const decipher = crypto.createDecipheriv(spec.nodeCipher, key, iv);
        decipher.setAutoPadding(false);
        const decrypted = Buffer.concat([decipher.update(privateSection), decipher.final()]);
        privateSection = new Uint8Array(decrypted.buffer, decrypted.byteOffset, decrypted.byteLength);
      }
      sensitiveBuffers.push(privateSection);
    } finally {
      derived.fill(0);
    }
  }

  const privReader = new SshWireReader(privateSection);
  const check1 = privReader.readUint32();
  const check2 = privReader.readUint32();
  if (check1 !== check2) {
    throw new Error('OpenSSH private key checksum mismatch.');
  }

  const keyType = privReader.readUtf8String();

  if (keyType === 'ssh-ed25519') {
    const pub32 = privReader.readBytes();
    const priv64 = privReader.readBytes();
    const comment = privReader.readUtf8String();
    const seed32 = priv64.slice(0, 32);
    sensitiveBuffers.push(priv64, seed32);

    const jwk: JsonWebKey = {
      kty: 'OKP',
      crv: 'Ed25519',
      x: toBase64Url(pub32),
      d: toBase64Url(seed32),
    };
    const keyObject = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
    return {
      keyObject,
      keyType: 'ssh-ed25519',
      publicKeyBlob,
      embeddedComment: comment,
      sensitiveBuffers,
    };
  }

  if (
    keyType === 'ecdsa-sha2-nistp256' ||
    keyType === 'ecdsa-sha2-nistp384' ||
    keyType === 'ecdsa-sha2-nistp521'
  ) {
    const curve = privReader.readUtf8String();
    const qBytes = privReader.readBytes();
    const dRaw = privReader.readBytes();
    const comment = privReader.readUtf8String();
    const meta = getEcCurveMeta(curve);

    if (qBytes.byteLength !== 1 + meta.coordLen * 2 || qBytes[0] !== 0x04) {
      throw new Error(`Invalid uncompressed EC point length for ${keyType}.`);
    }

    const xBytes = qBytes.subarray(1, 1 + meta.coordLen);
    const yBytes = qBytes.subarray(1 + meta.coordLen, 1 + meta.coordLen * 2);
    const dBytes = padLeft(stripLeadingZeros(dRaw), meta.coordLen);
    sensitiveBuffers.push(dRaw, dBytes);

    const jwk: JsonWebKey = {
      kty: 'EC',
      crv: meta.jwkCrv,
      x: toBase64Url(xBytes),
      y: toBase64Url(yBytes),
      d: toBase64Url(dBytes),
    };
    const keyObject = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
    return {
      keyObject,
      keyType: meta.keyType,
      publicKeyBlob,
      embeddedComment: comment,
      sensitiveBuffers,
    };
  }

  if (keyType === 'ssh-rsa') {
    const nRaw = privReader.readBytes();
    const eRaw = privReader.readBytes();
    const dRaw = privReader.readBytes();
    const iqmpRaw = privReader.readBytes();
    const pRaw = privReader.readBytes();
    const qRaw = privReader.readBytes();
    const comment = privReader.readUtf8String();
    sensitiveBuffers.push(dRaw, iqmpRaw, pRaw, qRaw);

    const dBig = bytesToBigInt(dRaw);
    const pBig = bytesToBigInt(pRaw);
    const qBig = bytesToBigInt(qRaw);
    const dpBytes = bigIntToUnsignedBytes(dBig % (pBig - 1n));
    const dqBytes = bigIntToUnsignedBytes(dBig % (qBig - 1n));
    sensitiveBuffers.push(dpBytes, dqBytes);

    const jwk: JsonWebKey = {
      kty: 'RSA',
      n: toBase64Url(stripLeadingZeros(nRaw)),
      e: toBase64Url(stripLeadingZeros(eRaw)),
      d: toBase64Url(stripLeadingZeros(dRaw)),
      p: toBase64Url(stripLeadingZeros(pRaw)),
      q: toBase64Url(stripLeadingZeros(qRaw)),
      dp: toBase64Url(dpBytes),
      dq: toBase64Url(dqBytes),
      qi: toBase64Url(stripLeadingZeros(iqmpRaw)),
    };
    const keyObject = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
    return {
      keyObject,
      keyType: 'ssh-rsa',
      publicKeyBlob,
      embeddedComment: comment,
      sensitiveBuffers,
    };
  }

  throw new Error(`Unsupported OpenSSH key type "${keyType}".`);
}

/**
 * Builds canonical OpenSSH wire-format public key blob from a Node.js `KeyObject`.
 */
function buildPublicKeyBlobFromKeyObject(privateKey: KeyObject): {
  keyType: SupportedSshKeyType;
  publicKeyBlob: Uint8Array;
} {
  const pubKey = crypto.createPublicKey(privateKey);
  const jwk = pubKey.export({ format: 'jwk' }) as JsonWebKey;

  if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && jwk.x) {
    const pubBytes = fromBase64Url(jwk.x);
    const blob = new SshWireWriter()
      .writeString('ssh-ed25519')
      .writeBytes(pubBytes)
      .toUint8Array();
    return { keyType: 'ssh-ed25519', publicKeyBlob: blob };
  }

  if (jwk.kty === 'EC' && jwk.crv && jwk.x && jwk.y) {
    const meta = getEcCurveMeta(jwk.crv);
    const xBytes = padLeft(fromBase64Url(jwk.x), meta.coordLen);
    const yBytes = padLeft(fromBase64Url(jwk.y), meta.coordLen);
    const uncompressed = new Uint8Array(1 + meta.coordLen * 2);
    uncompressed[0] = 0x04;
    uncompressed.set(xBytes, 1);
    uncompressed.set(yBytes, 1 + meta.coordLen);

    const blob = new SshWireWriter()
      .writeString(meta.keyType)
      .writeString(meta.sshCurve)
      .writeBytes(uncompressed)
      .toUint8Array();
    return { keyType: meta.keyType, publicKeyBlob: blob };
  }

  if (jwk.kty === 'RSA' && jwk.n && jwk.e) {
    const nBytes = fromBase64Url(jwk.n);
    const eBytes = fromBase64Url(jwk.e);
    const blob = new SshWireWriter()
      .writeString('ssh-rsa')
      .writeMpint(eBytes)
      .writeMpint(nBytes)
      .toUint8Array();
    return { keyType: 'ssh-rsa', publicKeyBlob: blob };
  }

  throw new Error(`Unsupported PEM key algorithm (${jwk.kty || 'unknown'}).`);
}

/**
 * Parses a single `server_key` VaultItem into a `LoadedSshIdentity` ready for SSH Agent serving.
 */
export async function loadSshIdentityFromVaultItem(
  item: VaultItem
): Promise<LoadedSshIdentity | null> {
  if (item.deleted_at || item.type !== 'server_key') {
    return null;
  }

  const rawPrivateKey = item.server_key_data?.private_key?.trim();
  if (!rawPrivateKey) {
    return null;
  }

  const defaultComment = [
    item.name || item.issuer || 'revolt-pass',
    item.server_key_data?.username && item.server_key_data?.host
      ? `${item.server_key_data.username}@${item.server_key_data.host}`
      : item.server_key_data?.host || item.account || '',
  ]
    .filter(Boolean)
    .join(' · ');

  const passphrase = item.server_key_data?.passphrase || undefined;

  if (rawPrivateKey.includes('BEGIN OPENSSH PRIVATE KEY')) {
    const parsed = parseOpenSshPrivateKey(rawPrivateKey, passphrase);
    const fingerprint = await computeSshKeyFingerprintSha256(parsed.publicKeyBlob);
    return {
      itemId: item.id,
      comment: defaultComment || parsed.embeddedComment || item.id,
      keyType: parsed.keyType,
      publicKeyBlob: parsed.publicKeyBlob,
      fingerprint,
      privateKey: parsed.keyObject,
      sensitiveBuffers: parsed.sensitiveBuffers,
    };
  }

  const keyObject = crypto.createPrivateKey({
    key: rawPrivateKey,
    format: 'pem',
    ...(passphrase ? { passphrase } : {}),
  });

  const { keyType, publicKeyBlob } = buildPublicKeyBlobFromKeyObject(keyObject);
  const fingerprint = await computeSshKeyFingerprintSha256(publicKeyBlob);

  return {
    itemId: item.id,
    comment: defaultComment || item.id,
    keyType,
    publicKeyBlob,
    fingerprint,
    privateKey: keyObject,
    sensitiveBuffers: [],
  };
}

/**
 * Signs an SSH Agent challenge (`SSH_AGENTC_SIGN_REQUEST`) conforming to
 * RFC 8709 (Ed25519), RFC 5656 (ECDSA), and RFC 8332 (RSA-SHA2-256 / RSA-SHA2-512).
 */
export function signSshChallenge(
  identity: LoadedSshIdentity,
  data: Uint8Array,
  flags: number
): { algorithm: string; signature: Uint8Array } {
  if (!identity.privateKey) {
    throw new Error('SSH identity key has been wiped or locked.');
  }

  const dataBuf = Buffer.from(data.buffer, data.byteOffset, data.byteLength);

  if (identity.keyType === 'ssh-ed25519') {
    const sig = crypto.sign(null, dataBuf, identity.privateKey);
    return {
      algorithm: 'ssh-ed25519',
      signature: new Uint8Array(sig.buffer, sig.byteOffset, sig.byteLength),
    };
  }

  if (
    identity.keyType === 'ecdsa-sha2-nistp256' ||
    identity.keyType === 'ecdsa-sha2-nistp384' ||
    identity.keyType === 'ecdsa-sha2-nistp521'
  ) {
    const meta = getEcCurveMeta(identity.keyType);
    const p1363 = crypto.sign(meta.hashAlg, dataBuf, {
      key: identity.privateKey,
      dsaEncoding: 'ieee-p1363',
    });
    const half = p1363.byteLength / 2;
    const r = new Uint8Array(p1363.buffer, p1363.byteOffset, half);
    const s = new Uint8Array(p1363.buffer, p1363.byteOffset + half, half);

    const encodedSig = new SshWireWriter()
      .writeMpint(r)
      .writeMpint(s)
      .toUint8Array();

    return {
      algorithm: identity.keyType,
      signature: encodedSig,
    };
  }

  // RSA (RFC 8332 flags)
  if ((flags & SSH_AGENT_RSA_SHA2_512) !== 0) {
    const sig = crypto.sign('sha512', dataBuf, identity.privateKey);
    return {
      algorithm: 'rsa-sha2-512',
      signature: new Uint8Array(sig.buffer, sig.byteOffset, sig.byteLength),
    };
  }
  if ((flags & SSH_AGENT_RSA_SHA2_256) !== 0) {
    const sig = crypto.sign('sha256', dataBuf, identity.privateKey);
    return {
      algorithm: 'rsa-sha2-256',
      signature: new Uint8Array(sig.buffer, sig.byteOffset, sig.byteLength),
    };
  }

  const sig = crypto.sign('sha1', dataBuf, identity.privateKey);
  return {
    algorithm: 'ssh-rsa',
    signature: new Uint8Array(sig.buffer, sig.byteOffset, sig.byteLength),
  };
}

/**
 * Overwrites tracked raw key material buffers with zeros and drops KeyObject reference.
 */
export function wipeSshIdentity(identity: LoadedSshIdentity): void {
  for (const buf of identity.sensitiveBuffers) {
    buf.fill(0);
  }
  identity.sensitiveBuffers.length = 0;
  identity.privateKey = null;
}
