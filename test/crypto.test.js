import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  encryptBuffer, decryptBuffer, sha256Hex, b64Encode, b64Decode, isVaultFile,
} from '../src/crypto.js';

const PW = 'correct horse battery staple';

test('encrypt -> decrypt returns the exact original bytes', () => {
  const plain = Buffer.from('Nhật – Việt bilingual secret 資料\n'.repeat(50), 'utf8');
  const back = decryptBuffer(encryptBuffer(plain, PW), PW);
  assert.deepEqual(back, plain);
});

test('round-trip works for random binary data and an empty file', () => {
  const bin = randomBytes(4096);
  assert.deepEqual(decryptBuffer(encryptBuffer(bin, PW), PW), bin);
  const empty = Buffer.alloc(0);
  assert.deepEqual(decryptBuffer(encryptBuffer(empty, PW), PW), empty);
});

test('two encryptions of the same file differ (random salt and nonce)', () => {
  const plain = Buffer.from('same input');
  assert.notDeepEqual(encryptBuffer(plain, PW), encryptBuffer(plain, PW));
});

test('a wrong password is rejected', () => {
  const blob = encryptBuffer(Buffer.from('secret'), PW);
  assert.throws(() => decryptBuffer(blob, 'wrong password'), /wrong password or the file was modified/);
});

test('flipping one byte in the ciphertext is detected', () => {
  const blob = Buffer.from(encryptBuffer(Buffer.from('important data'), PW));
  blob[40] ^= 0xff; // inside the ciphertext region
  assert.throws(() => decryptBuffer(blob, PW), /wrong password or the file was modified/);
});

test('flipping one byte in the header/salt is detected', () => {
  const blob = Buffer.from(encryptBuffer(Buffer.from('important data'), PW));
  blob[6] ^= 0x01; // inside the salt
  assert.throws(() => decryptBuffer(blob, PW), /wrong password or the file was modified/);
});

test('a truncated file is rejected', () => {
  const blob = encryptBuffer(Buffer.from('important data'), PW);
  assert.throws(() => decryptBuffer(blob.subarray(0, blob.length - 5), PW), /Decryption failed|too short/);
});

test('non-vault data is recognised and rejected', () => {
  const junk = Buffer.from('just some text, not encrypted at all........');
  assert.equal(isVaultFile(junk), false);
  assert.throws(() => decryptBuffer(junk, PW), /Not a vaultfile/);
  assert.equal(isVaultFile(encryptBuffer(Buffer.from('x'), PW)), true);
});

test('sha256Hex matches the published SHA-256 test vector for "abc"', () => {
  assert.equal(
    sha256Hex(Buffer.from('abc')),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  );
});

test('base64 round-trips UTF-8 text and matches known encodings', () => {
  assert.equal(b64Encode(Buffer.from('hello')), 'aGVsbG8=');
  const text = 'Xin chào, こんにちは';
  assert.equal(b64Decode(b64Encode(Buffer.from(text, 'utf8'))).toString('utf8'), text);
});

test('base64url output has no + / or padding characters', () => {
  const bin = Buffer.from([0xfb, 0xff, 0xfe, 0x00, 0x01]);
  const encoded = b64Encode(bin, { urlSafe: true });
  assert.ok(!/[+/=]/.test(encoded), `not url-safe: ${encoded}`);
  assert.deepEqual(b64Decode(encoded), bin);
});
