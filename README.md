# vaultfile

**Encrypt a file with a password. One command, modern cryptography, nothing to install.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

You need to send a tax document, a backup archive, or a folder of family photos through a channel you don't fully trust. The options are a 1990s zip password (broken), a full GPG key ceremony (overkill), or a website you upload the file to (absolutely not).

`vaultfile` is the middle path: one command, a strong password, done.

## How it works

- **AES-256-GCM** encryption — the authenticated standard used by TLS
- **scrypt** key derivation with a random 16-byte salt per file, so passwords resist brute force and identical files encrypt differently every time
- **Tamper-evident**: GCM authentication means flipping even one byte of a `.vlt` file makes decryption fail loudly instead of silently returning garbage
- Built **only on `node:crypto`** — no third-party crypto code to trust
- File format is 4 fields and documented in the source: `VLT1 | salt | nonce | ciphertext+tag`

## Quick start

```sh
# encrypt (writes tax-return.pdf.vlt)
export VAULTFILE_PASSWORD='a long passphrase you will remember'
npx vaultfile encrypt tax-return.pdf

# decrypt (restores tax-return.pdf)
npx vaultfile decrypt tax-return.pdf.vlt

# also handy: checksums and base64
npx vaultfile hash backup.zip
npx vaultfile b64 encode 'hello' --url
```

The password comes from `--password` or the `VAULTFILE_PASSWORD` environment variable (preferred — it stays out of your shell history). There is deliberately no interactive prompt, so scripts and CI can use it unattended.

## Honest limitations

- If you forget the password, the file is gone. That is the point of encryption; there is no backdoor.
- `vaultfile` protects a file at rest or in transit. It does not protect a file on a machine that is already compromised.
- Very large files are loaded into memory; for multi-gigabyte archives use a streaming tool.

## Tests

The test suite proves the properties that matter: encrypt→decrypt returns the exact original bytes, a wrong password is rejected, flipping one byte in the header *or* the ciphertext is detected, truncated files are rejected, and the hash helper matches the published SHA-256 test vectors.

```sh
npm test
```

## License

MIT © Nguyen Duy Duc
