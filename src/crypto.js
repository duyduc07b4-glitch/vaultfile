// Password-based file encryption for vaultfile, built only on node:crypto.
// Format: "VLT1" | salt(16) | nonce(12) | ciphertext | GCM tag(16)
// Key: scrypt(password, salt, 32). AES-256-GCM gives tamper detection for free:
// any flipped byte, wrong password or truncation fails authentication.

import {
  randomBytes, scryptSync, createCipheriv, createDecipheriv, createHash,
} from 'node:crypto';

const MAGIC = Buffer.from('VLT1', 'ascii');
const SALT_LEN = 16;
const NONCE_LEN = 12;
const KEY_LEN = 32;
const SCRYPT = { N: 16384, r: 8, p: 1 };

export function deriveKey(password, salt) {
  if (!password) throw new Error('A password is required');
  return scryptSync(String(password), salt, KEY_LEN, SCRYPT);
}

export function encryptBuffer(plain, password) {
  const salt = randomBytes(SALT_LEN);
  const nonce = randomBytes(NONCE_LEN);
  const key = deriveKey(password, salt);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const body = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([MAGIC, salt, nonce, body, tag]);
}

export function decryptBuffer(blob, password) {
  if (blob.length < 4 || !blob.subarray(0, 4).equals(MAGIC)) {
    throw new Error('Not a vaultfile: missing VLT1 header');
  }
  if (blob.length < MAGIC.length + SALT_LEN + NONCE_LEN + 16) {
    throw new Error('File is too short to be a vaultfile (truncated?)');
  }
  const salt = blob.subarray(4, 4 + SALT_LEN);
  const nonce = blob.subarray(4 + SALT_LEN, 4 + SALT_LEN + NONCE_LEN);
  const tag = blob.subarray(blob.length - 16);
  const body = blob.subarray(4 + SALT_LEN + NONCE_LEN, blob.length - 16);
  const key = deriveKey(password, salt);
  const decipher = createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    throw new Error('Decryption failed: wrong password or the file was modified');
  }
}

export function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

export function b64Encode(data, { urlSafe = false } = {}) {
  return Buffer.from(data).toString(urlSafe ? 'base64url' : 'base64');
}

export function b64Decode(str) {
  const s = String(str).trim();
  // Node's base64 decoder accepts both alphabets; normalise padding anyway.
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

export function isVaultFile(buf) {
  return buf.length >= 4 && buf.subarray(0, 4).equals(MAGIC);
}
