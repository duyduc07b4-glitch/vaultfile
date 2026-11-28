#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import {
  encryptBuffer, decryptBuffer, sha256Hex, b64Encode, b64Decode, isVaultFile,
} from './crypto.js';

const VERSION = '0.1.0';

const HELP = `vaultfile ${VERSION} — encrypt a file with a password. AES-256-GCM + scrypt, node:crypto only.

Usage:
  vaultfile encrypt <file> [-o out.vlt] [--password <pw>]
  vaultfile decrypt <file.vlt> [-o out] [--password <pw>]
  vaultfile hash <file>                 Print the file's SHA-256.
  vaultfile b64 encode <text> [--url]   Base64 (or base64url) encode text.
  vaultfile b64 decode <text>           Decode base64/base64url to text.

Password resolution order: --password, then the VAULTFILE_PASSWORD
environment variable. There is deliberately no interactive prompt, so the
tool stays scriptable; prefer the environment variable so the password
does not land in your shell history.

Encrypted files get the .vlt extension by default. Any modification to a
.vlt file — even one byte — makes decryption fail loudly.`;

function fail(msg) {
  console.error(`vaultfile: ${msg}`);
  process.exit(2);
}

function parseArgs(argv) {
  const positional = [];
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--password') opts.password = argv[++i];
    else if (a === '-o') opts.o = argv[++i];
    else if (a === '--url') opts.url = true;
    else positional.push(a);
  }
  return { positional, opts };
}

function password(opts) {
  const pw = opts.password || process.env.VAULTFILE_PASSWORD;
  if (!pw) fail('no password: pass --password or set VAULTFILE_PASSWORD');
  return pw;
}

function read(file) {
  try { return readFileSync(file); }
  catch { fail(`cannot read ${file}`); }
}

function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h') { console.log(HELP); return; }
  if (cmd === '--version') { console.log(VERSION); return; }
  const { positional, opts } = parseArgs(rest);

  switch (cmd) {
    case 'encrypt': {
      const file = positional[0];
      if (!file) fail('missing file');
      const out = opts.o || `${file}.vlt`;
      writeFileSync(out, encryptBuffer(read(file), password(opts)));
      console.log(`encrypted -> ${out}`);
      break;
    }
    case 'decrypt': {
      const file = positional[0];
      if (!file) fail('missing file');
      const blob = read(file);
      if (!isVaultFile(blob)) fail(`${file} is not a vaultfile (no VLT1 header)`);
      let plain;
      try { plain = decryptBuffer(blob, password(opts)); }
      catch (e) { fail(e.message); }
      const out = opts.o || (file.endsWith('.vlt') ? file.slice(0, -4) : `${file}.dec`);
      writeFileSync(out, plain);
      console.log(`decrypted -> ${out}`);
      break;
    }
    case 'hash': {
      if (!positional[0]) fail('missing file');
      console.log(`${sha256Hex(read(positional[0]))}  ${positional[0]}`);
      break;
    }
    case 'b64': {
      const [sub, text] = positional;
      if (sub === 'encode') console.log(b64Encode(Buffer.from(text ?? '', 'utf8'), { urlSafe: !!opts.url }));
      else if (sub === 'decode') process.stdout.write(b64Decode(text ?? '').toString('utf8') + '\n');
      else fail('usage: vaultfile b64 encode|decode <text>');
      break;
    }
    default:
      fail(`unknown command: ${cmd} (try --help)`);
  }
}

main();
