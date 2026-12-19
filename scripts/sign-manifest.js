#!/usr/bin/env node
/**
 * Offline Ed25519 manifest signing & verification helper for WebCare Pro Security & Firewall.
 *
 * Usage:
 *   node scripts/sign-manifest.js keygen --out-dir <offline-secure-dir>
 *   node scripts/sign-manifest.js sign   --manifest includes/System/plugin-manifest.json --key <private.pem> [--out includes/System/plugin-manifest.sig]
 *   node scripts/sign-manifest.js verify --manifest includes/System/plugin-manifest.json --sig includes/System/plugin-manifest.sig --pub <public.pem>
 *
 * SECURITY:
 *   - NEVER commit or store private keys inside the repository or release ZIP.
 *   - Keep the private key offline on an encrypted drive or hardware-backed vault.
 */
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const val = argv[i + 1];
      if (!val || val.startsWith('--')) {
        throw new Error(`Missing value for --${key}`);
      }
      args[key] = val;
      i++;
    } else {
      args._.push(token);
    }
  }
  return args;
}

function cmdKeygen(args) {
  const outDir = args['out-dir'];
  if (!outDir) {
    throw new Error('Specify --out-dir pointing OUTSIDE this repository.');
  }
  const resolvedOut = path.resolve(outDir);
  const repoRoot = path.resolve(__dirname, '..');
  if (resolvedOut === repoRoot || resolvedOut.startsWith(repoRoot + path.sep)) {
    throw new Error('Refusing to generate private release keys inside the repository tree.');
  }
  fs.mkdirSync(resolvedOut, { recursive: true, mode: 0o700 });
  const privPath = path.join(resolvedOut, 'webcare-release-ed25519-private.pem');
  const pubPath = path.join(resolvedOut, 'webcare-release-ed25519-public.pem');
  const rawPubPath = path.join(resolvedOut, 'webcare-release-ed25519-public.hex');

  if (fs.existsSync(privPath) || fs.existsSync(pubPath)) {
    throw new Error('Key files already exist in target directory; refusing to overwrite.');
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  // Ed25519 SPKI DER ends with the 32-byte raw public key
  const rawPubHex = spkiDer.subarray(spkiDer.length - 32).toString('hex');

  fs.writeFileSync(privPath, privPem, { mode: 0o600 });
  fs.writeFileSync(pubPath, pubPem, { mode: 0o644 });
  fs.writeFileSync(rawPubPath, rawPubHex + '\n', { mode: 0o644 });

  console.log(`Generated offline Ed25519 keypair:`);
  console.log(`  Private key (KEEP OFFLINE, 0600): ${privPath}`);
  console.log(`  Public key (PEM):                 ${pubPath}`);
  console.log(`  Public key (64-hex for PHP):      ${rawPubHex}`);
}

function cmdSign(args) {
  const manifestPath = args.manifest || 'includes/System/plugin-manifest.json';
  const keyPath = args.key;
  const outPath = args.out || manifestPath.replace(/\.json$/i, '.sig');
  if (!keyPath) {
    throw new Error('Specify --key <path-to-private.pem>');
  }
  const bytes = fs.readFileSync(manifestPath);
  const privateKey = crypto.createPrivateKey(fs.readFileSync(keyPath, 'utf8'));
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Signing key must be an Ed25519 private key.');
  }
  const sig = crypto.sign(null, bytes, privateKey);
  const payload = {
    algorithm: 'ed25519',
    manifest_sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
    signature_hex: sig.toString('hex'),
    signed_at: new Date().toISOString(),
  };
  fs.writeFileSync(outPath, JSON.stringify(payload, null, 2) + '\n', { mode: 0o644 });
  console.log(`Signed ${manifestPath} -> ${outPath}`);
  console.log(`  manifest_sha256: ${payload.manifest_sha256}`);
}

function cmdVerify(args) {
  const manifestPath = args.manifest || 'includes/System/plugin-manifest.json';
  const sigPath = args.sig || manifestPath.replace(/\.json$/i, '.sig');
  const pubPath = args.pub;
  if (!pubPath) {
    throw new Error('Specify --pub <path-to-public.pem>');
  }
  const bytes = fs.readFileSync(manifestPath);
  const sigPayload = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
  const actualHash = crypto.createHash('sha256').update(bytes).digest('hex');
  if (sigPayload.algorithm !== 'ed25519') {
    throw new Error(`Unsupported signature algorithm: ${sigPayload.algorithm}`);
  }
  if (sigPayload.manifest_sha256 !== actualHash) {
    throw new Error(`Manifest SHA-256 mismatch (expected ${sigPayload.manifest_sha256}, got ${actualHash})`);
  }
  const publicKey = crypto.createPublicKey(fs.readFileSync(pubPath, 'utf8'));
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Public key must be an Ed25519 key.');
  }
  const sig = Buffer.from(sigPayload.signature_hex, 'hex');
  const ok = crypto.verify(null, bytes, publicKey, sig);
  if (!ok) {
    throw new Error('Ed25519 signature verification FAILED.');
  }
  console.log(`VERIFIED Ed25519 signature for ${manifestPath} (sha256=${actualHash})`);
}

try {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];
  if (cmd === 'keygen') cmdKeygen(args);
  else if (cmd === 'sign') cmdSign(args);
  else if (cmd === 'verify') cmdVerify(args);
  else {
    console.error('Usage: node scripts/sign-manifest.js <keygen|sign|verify> [options]');
    process.exit(1);
  }
} catch (err) {
  console.error(`ERROR: ${err.message}`);
  process.exit(1);
}
