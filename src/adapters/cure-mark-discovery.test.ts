import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { TRUSTED_CURE_MARK_KEYS } from '../engine/trusted-cure-mark-keys';
import { discoverCureMarks } from './cure-mark-discovery';

const receipt = readFileSync('artifacts/rc8/cure-mark.json', 'utf8');

describe('discoverCureMarks', () => {
  it('accepts a signed immutable receipt through authorized ADB over LAN', async () => {
    const marks = await discoverCureMarks([
      { serial: '127.0.0.1:54321', state: 'device', model: 'TVBOX' },
    ], async (_serial, command) => {
      expect(command).toEqual(['cat', '/vendor/etc/curebox/receipt.json']);
      return receipt;
    }, TRUSTED_CURE_MARK_KEYS);

    expect(marks).toEqual([expect.objectContaining({
      source: 'LAN',
      transport: '127.0.0.1:54321',
      receiptId: 'dinax-exact-specimen-v13-rc8-20260828',
    })]);
  });

  it('continues to label a direct authorized device as USB', async () => {
    const marks = await discoverCureMarks([
      { serial: '0123456789', state: 'device', model: 'TVBOX' },
    ], async () => receipt, TRUSTED_CURE_MARK_KEYS);

    expect(marks[0]).toEqual(expect.objectContaining({ source: 'USB', transport: '0123456789' }));
  });
});
