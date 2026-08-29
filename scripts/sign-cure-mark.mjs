import { readFile, writeFile } from 'node:fs/promises';
import { createPrivateKey, sign } from 'node:crypto';

const [privateKeyPath, keyId, payloadPath, outputPath] = process.argv.slice(2);
if (!privateKeyPath || !keyId || !payloadPath || !outputPath) {
  throw new Error('Usage: node scripts/sign-cure-mark.mjs PRIVATE_KEY KEY_ID PAYLOAD_JSON OUTPUT_JSON');
}

const payloadObject = JSON.parse(await readFile(payloadPath, 'utf8'));
const payloadBytes = Buffer.from(JSON.stringify(payloadObject), 'utf8');
const privateKey = createPrivateKey(await readFile(privateKeyPath, 'utf8'));
const envelope = {
  schemaVersion: 1,
  keyId,
  payload: payloadBytes.toString('base64url'),
  signature: sign(null, payloadBytes, privateKey).toString('base64url'),
};
await writeFile(outputPath, `${JSON.stringify(envelope, null, 2)}\n`, { mode: 0o644 });
