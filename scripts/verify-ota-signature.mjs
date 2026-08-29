import { mkdtemp, open, readFile, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';

const [packagePath, expectedFingerprint, openssl = 'openssl'] = process.argv.slice(2);
if (!packagePath || !/^[0-9A-Fa-f]{64}$/.test(expectedFingerprint || '')) {
  throw new Error('Usage: node scripts/verify-ota-signature.mjs PACKAGE SIGNER_SHA256 [OPENSSL]');
}

const run = (args) => {
  const result = spawnSync(openssl, args, { encoding: 'utf8' });
  if (result.status !== 0) throw new Error(`${openssl} ${args[0]} failed: ${result.stderr.trim()}`);
  return result.stdout;
};

const temporary = await mkdtemp(path.join(os.tmpdir(), 'curebox-ota-verify.'));
try {
  const signaturePath = path.join(temporary, 'signature.der');
  const contentPath = path.join(temporary, 'signed-content.bin');
  const signerPath = path.join(temporary, 'signer.pem');
  const source = await open(packagePath, 'r');
  try {
    const stat = await source.stat();
    const footer = Buffer.alloc(6);
    await source.read(footer, 0, footer.length, stat.size - footer.length);
    if (footer[2] !== 0xff || footer[3] !== 0xff) throw new Error('Missing Android whole-file signature footer');
    const signatureStart = footer.readUInt16LE(0);
    const commentSize = footer.readUInt16LE(4);
    const signatureLength = signatureStart - 6;
    const signatureOffset = stat.size - signatureStart;
    const signedLength = stat.size - commentSize - 2;
    if (signatureStart <= 6 || signatureStart > commentSize || signedLength <= 1024) {
      throw new Error('Invalid Android whole-file signature geometry');
    }
    const signature = Buffer.alloc(signatureLength);
    await source.read(signature, 0, signature.length, signatureOffset);
    const signatureFile = await open(signaturePath, 'wx', 0o400);
    await signatureFile.writeFile(signature);
    await signatureFile.close();

    const contentFile = await open(contentPath, 'wx', 0o600);
    const buffer = Buffer.alloc(1024 * 1024);
    let offset = 0;
    while (offset < signedLength) {
      const wanted = Math.min(buffer.length, signedLength - offset);
      const { bytesRead } = await source.read(buffer, 0, wanted, offset);
      if (bytesRead !== wanted) throw new Error('Short signed-content read');
      await contentFile.write(buffer, 0, bytesRead, offset);
      offset += bytesRead;
    }
    await contentFile.sync();
    await contentFile.close();
  } finally {
    await source.close();
  }

  run(['cms', '-verify', '-binary', '-inform', 'DER', '-in', signaturePath,
    '-content', contentPath, '-noverify', '-signer', signerPath, '-out', os.devNull]);
  const signer = await readFile(signerPath, 'utf8');
  if ((signer.match(/-----BEGIN CERTIFICATE-----/g) || []).length !== 1) {
    throw new Error('Expected exactly one verified signer');
  }
  const fingerprintOutput = run(['x509', '-in', signerPath, '-noout', '-fingerprint', '-sha256']);
  const actualFingerprint = fingerprintOutput.split('=', 2)[1]?.replaceAll(':', '').trim().toUpperCase();
  if (actualFingerprint !== expectedFingerprint.toUpperCase()) {
    throw new Error(`Signer fingerprint ${actualFingerprint} does not match expected value`);
  }

  const tampered = await open(contentPath, 'r+');
  const byte = Buffer.alloc(1);
  await tampered.read(byte, 0, 1, 1024);
  byte[0] ^= 1;
  await tampered.write(byte, 0, 1, 1024);
  await tampered.sync();
  await tampered.close();
  const negative = spawnSync(openssl, ['cms', '-verify', '-binary', '-inform', 'DER',
    '-in', signaturePath, '-content', contentPath, '-noverify', '-out', os.devNull]);
  if (negative.status === 0) throw new Error('Tampered signed content unexpectedly verified');

  process.stdout.write(`signer_sha256=${actualFingerprint}\ntamper_negative_control=PASS\n`);
} finally {
  await rm(temporary, { recursive: true, force: true });
}
