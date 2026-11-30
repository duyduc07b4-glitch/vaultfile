---
name: vaultfile
description: Encrypt a file with a password using AES-256-GCM and scrypt key derivation, decrypt it back byte for byte, and detect any tampering; also provides SHA-256 checksums and base64 helpers. Use when a file must travel or rest through a channel that is not fully trusted and a full GPG setup is overkill. Never use it when the password might be forgotten, since there is no recovery, and never treat it as protection on a machine that is already compromised.
---

# vaultfile

`vaultfile` encrypts a file with a password in one command.
Encryption is AES-256-GCM with a key derived by scrypt from a
random 16-byte salt per file, built only on `node:crypto` — no
third-party crypto code to trust. Because GCM is
authenticated, flipping even one byte of a `.vlt` file makes
decryption fail loudly instead of returning garbage. The file
format is four fields and documented in the source:
`VLT1 | salt | nonce | ciphertext+tag`. It also provides
SHA-256 checksums and base64/base64url helpers.

Requires Node.js ≥ 18. Zero dependencies, fully offline. Not
on npm — run it in place from a clone of the repository (the
`npx vaultfile` form in the README only works once the package
is published; from a clone use the `node src/cli.js` form
below).

The password comes from `--password` or the
`VAULTFILE_PASSWORD` environment variable — prefer the
environment variable so the password stays out of shell
history. There is deliberately no interactive prompt, so
scripts and CI can run it unattended.

## When to use

- Sending or storing a sensitive file (a document scan, a
  backup archive) through a channel you do not fully trust.
- Scripted or CI encryption where an interactive prompt
  would block the pipeline.
- Quick integrity checks with `hash`, and base64 or
  base64url encoding of short text with `b64`.

## When NOT to use

- When the password could be forgotten — there is no
  backdoor and no recovery; a lost password means the file
  is gone. That is the point of the tool.
- On a machine that may already be compromised — vaultfile
  protects a file at rest or in transit, not the endpoint.
- For multi-gigabyte files — the whole file is loaded into
  memory; use a streaming tool for very large archives.

## Commands

Run from the repository clone:

```bash
export VAULTFILE_PASSWORD='a long passphrase you will remember'
node src/cli.js encrypt notes.txt               # writes notes.txt.vlt
node src/cli.js decrypt notes.txt.vlt           # restores notes.txt
node src/cli.js encrypt notes.txt -o archive.vlt --password 'a long passphrase'
node src/cli.js hash backup.zip                 # print the file's SHA-256
node src/cli.js b64 encode 'hello' --url        # base64url instead of base64
node src/cli.js b64 decode 'aGVsbG8='           # decode base64/base64url to text
node src/cli.js --help                          # help
```

Exit codes, verified below: `0` on success; `2` on failure
(wrong password, tampered file, unknown command). Running
with no arguments prints the help text and exits `0`.

## Verified behavior (smoke-tested 30/11/2026, fictional data)

- Encrypting a fictional text file with a fictional
  passphrase from `VAULTFILE_PASSWORD` produced a `.vlt`
  file; decrypting it restored the file byte for byte
  (verified identical with `cmp`).
- Decrypting with a wrong password failed with
  `Decryption failed: wrong password or the file was
  modified`, exited 2, and wrote no output file.
- Flipping one byte inside a copy of the `.vlt` file made
  decryption fail the same way, exit 2 — tampering is
  detected, never silently accepted.
- `hash` printed exactly the SHA-256 that the system
  `sha256sum` reported for the same file, and the library
  `sha256Hex('abc')` matches the published test vector.
- `b64 encode 'hello vault'` printed `aGVsbG8gdmF1bHQ=`,
  `--url` produced the unpadded URL-safe form, and
  `b64 decode` returned the original text.
- `-o` chose a custom output name and `--password` supplied
  the password without the environment variable.
- Library calls verified: `encryptBuffer` /
  `decryptBuffer` round-tripped a buffer, and `isVaultFile`
  recognised the produced blob.

## Library use

```js
import { encryptBuffer, decryptBuffer, sha256Hex } from './src/crypto.js';

const blob = encryptBuffer(Buffer.from('secret note'), 'a passphrase');
decryptBuffer(blob, 'a passphrase').toString();   // 'secret note'
sha256Hex('abc');
// 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
```

## Limitations

Honest list:

- A forgotten password is unrecoverable by design.
- Files are loaded fully into memory — not suited to
  multi-gigabyte archives.
- Protection covers the file at rest or in transit only;
  it does nothing for a compromised endpoint, and the
  decrypted copy on disk is as exposed as any plain file.
