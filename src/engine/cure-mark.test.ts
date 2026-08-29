import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { verifyCureMark, type CureMarkPayload } from './cure-mark';
import { TRUSTED_CURE_MARK_KEYS } from './trusted-cure-mark-keys';

const payload: CureMarkPayload = {
  schemaVersion: 1,
  receiptId: 'fixture-receipt-0001',
  product: 'curebox',
  bundleId: 'dinax-hi3798mv310-exact-specimen-v13-rc8',
  result: 'PASS',
  classification: 'remediated-with-residual-risk',
  completedAt: '2026-08-28T09:12:52-03:00',
  target: {
    hardware: 'bigfish',
    systemSha256: 'b'.repeat(64),
    vendorSha256: 'c'.repeat(64),
    launcherSha256: 'd'.repeat(64),
  },
  evidence: { recoveryJournalFinalLine: 'RESULT=PASS' },
};

const makeEnvelope = (payloadOverride: unknown = payload) => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const payloadBytes = Buffer.from(JSON.stringify(payloadOverride));
  return {
    raw: JSON.stringify({
      schemaVersion: 1,
      keyId: 'fixture-key',
      payload: payloadBytes.toString('base64url'),
      signature: sign(null, payloadBytes, privateKey).toString('base64url'),
    }),
    keys: { 'fixture-key': publicKey.export({ type: 'spki', format: 'pem' }).toString() },
  };
};

describe('verifyCureMark', () => {
  it('matches the shared verifier corpus', () => {
    const corpus = JSON.parse(readFileSync('test/fixtures/cure-mark/corpus.json', 'utf8')) as {
      cases: Array<{ source: string; mutation: string; valid: boolean }>;
    };
    corpus.cases.forEach((fixture) => {
      const parsed = JSON.parse(readFileSync(fixture.source, 'utf8')) as Record<string, unknown>;
      if (fixture.mutation === 'flip-signature') {
        const signature = String(parsed.signature);
        parsed.signature = `${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`;
      } else if (fixture.mutation === 'extra-envelope-key') {
        parsed.unexpected = true;
      } else if (fixture.mutation === 'extra-payload-key') {
        const decoded = Buffer.from(String(parsed.payload), 'base64url').toString('utf8');
        const mutated = { ...(JSON.parse(decoded) as Record<string, unknown>), unexpected: true };
        parsed.payload = Buffer.from(JSON.stringify(mutated)).toString('base64url');
      }
      expect(verifyCureMark(JSON.stringify(parsed), TRUSTED_CURE_MARK_KEYS) !== null).toBe(fixture.valid);
    });
  });

  it('verifies the committed exact RC8 dent with the production trust anchor', () => {
    const raw = readFileSync('artifacts/rc8/cure-mark.json', 'utf8');
    const verified = verifyCureMark(raw, TRUSTED_CURE_MARK_KEYS);
    expect(verified?.payload.receiptId).toBe('dinax-exact-specimen-v13-rc8-20260828');
  });

  it('accepts a strictly shaped receipt signed by a trusted key', () => {
    const fixture = makeEnvelope();
    expect(verifyCureMark(fixture.raw, fixture.keys)?.payload).toEqual(payload);
  });

  it('rejects any payload alteration', () => {
    const fixture = makeEnvelope();
    const envelope = JSON.parse(fixture.raw);
    envelope.payload = Buffer.from(JSON.stringify({ ...payload, result: 'REFUSE' })).toString('base64url');
    expect(verifyCureMark(JSON.stringify(envelope), fixture.keys)).toBeNull();
  });

  it('rejects a valid signature from an untrusted key', () => {
    const fixture = makeEnvelope();
    expect(verifyCureMark(fixture.raw, {})).toBeNull();
  });

  it('rejects extra unsigned semantics inside a signed payload', () => {
    const fixture = makeEnvelope({ ...payload, override: true });
    expect(verifyCureMark(fixture.raw, fixture.keys)).toBeNull();
  });

  it('rejects oversized input before parsing', () => {
    expect(verifyCureMark(' '.repeat(64 * 1024 + 1), {})).toBeNull();
  });
});
