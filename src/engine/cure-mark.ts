import { createPublicKey, verify } from 'node:crypto';

const MAX_ENVELOPE_BYTES = 64 * 1024;
const SHA256_RE = /^[0-9a-f]{64}$/;

export interface CureMarkPayload {
  schemaVersion: 1;
  receiptId: string;
  product: 'curebox';
  bundleId: string;
  result: 'PASS';
  classification: 'remediated-with-residual-risk';
  completedAt: string;
  target: {
    hardware: 'bigfish';
    systemSha256: string;
    vendorSha256: string;
    launcherSha256: string;
  };
  evidence: {
    recoveryJournalFinalLine: 'RESULT=PASS';
  };
}

export interface VerifiedCureMark {
  keyId: string;
  payload: CureMarkPayload;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const hasExactKeys = (value: Record<string, unknown>, expected: string[]): boolean => {
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  return actual.length === wanted.length && actual.every((key, index) => key === wanted[index]);
};

const decodeBase64Url = (value: string): Buffer | null => {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  try {
    const decoded = Buffer.from(value, 'base64url');
    return decoded.toString('base64url') === value ? decoded : null;
  } catch {
    return null;
  }
};

const parsePayload = (bytes: Buffer): CureMarkPayload | null => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString('utf8'));
  } catch {
    return null;
  }
  if (!isRecord(parsed) || !hasExactKeys(parsed, [
    'schemaVersion',
    'receiptId',
    'product',
    'bundleId',
    'result',
    'classification',
    'completedAt',
    'target',
    'evidence',
  ])) return null;
  if (!isRecord(parsed.target)
    || !hasExactKeys(parsed.target, ['hardware', 'systemSha256', 'vendorSha256', 'launcherSha256'])
    || !isRecord(parsed.evidence)
    || !hasExactKeys(parsed.evidence, ['recoveryJournalFinalLine'])) return null;

  const valid = parsed.schemaVersion === 1
    && parsed.product === 'curebox'
    && typeof parsed.receiptId === 'string'
    && /^[a-z0-9][a-z0-9._-]{7,127}$/.test(parsed.receiptId)
    && typeof parsed.bundleId === 'string'
    && /^[a-z0-9][a-z0-9._-]{7,127}$/.test(parsed.bundleId)
    && parsed.result === 'PASS'
    && parsed.classification === 'remediated-with-residual-risk'
    && typeof parsed.completedAt === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(parsed.completedAt)
    && !Number.isNaN(Date.parse(parsed.completedAt))
    && parsed.target.hardware === 'bigfish'
    && typeof parsed.target.systemSha256 === 'string'
    && SHA256_RE.test(parsed.target.systemSha256)
    && typeof parsed.target.vendorSha256 === 'string'
    && SHA256_RE.test(parsed.target.vendorSha256)
    && typeof parsed.target.launcherSha256 === 'string'
    && SHA256_RE.test(parsed.target.launcherSha256)
    && parsed.evidence.recoveryJournalFinalLine === 'RESULT=PASS';
  return valid ? parsed as unknown as CureMarkPayload : null;
};

export const verifyCureMark = (
  rawEnvelope: string,
  trustedKeys: Readonly<Record<string, string>>,
): VerifiedCureMark | null => {
  if (Buffer.byteLength(rawEnvelope, 'utf8') > MAX_ENVELOPE_BYTES) return null;
  let envelope: unknown;
  try {
    envelope = JSON.parse(rawEnvelope);
  } catch {
    return null;
  }
  if (!isRecord(envelope)
    || !hasExactKeys(envelope, ['schemaVersion', 'keyId', 'payload', 'signature'])
    || envelope.schemaVersion !== 1
    || typeof envelope.keyId !== 'string'
    || typeof envelope.payload !== 'string'
    || typeof envelope.signature !== 'string') return null;

  const publicKeyPem = trustedKeys[envelope.keyId];
  const payloadBytes = decodeBase64Url(envelope.payload);
  const signatureBytes = decodeBase64Url(envelope.signature);
  if (!publicKeyPem || !payloadBytes || !signatureBytes || signatureBytes.length !== 64) return null;

  let signatureValid = false;
  try {
    signatureValid = verify(null, payloadBytes, createPublicKey(publicKeyPem), signatureBytes);
  } catch {
    return null;
  }
  if (!signatureValid) return null;
  const payload = parsePayload(payloadBytes);
  return payload ? { keyId: envelope.keyId, payload } : null;
};
