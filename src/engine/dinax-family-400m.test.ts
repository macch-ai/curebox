import { describe, expect, it } from 'vitest';
import {
  classifyDinax400m,
  describeDinax400mRecoveryFailure,
  DINAX_400M_LAYOUT,
  DINAX_400M_PARTITIONS,
  type Dinax400mObservation,
} from './dinax-family-400m';

const observation = (fingerprint: string): Dinax400mObservation => ({
  serial: 'family-member',
  hardware: 'bigfish',
  model: 'TVBOX',
  fingerprint,
  rootUid: '0',
  wifi: '0',
  routes: '192.168.77.0/24 dev eth0',
  cmdline: `androidboot.hardware=bigfish blkdevparts=${DINAX_400M_LAYOUT}`,
  flashBytes: '7650410496',
  partitionSizes: Object.fromEntries(DINAX_400M_PARTITIONS.map(([name, , bytes]) => [name, String(bytes)])),
  partitionLinks: Object.fromEntries(DINAX_400M_PARTITIONS.map(([name, device]) => [name, device])),
  bundleVerified: true,
});

describe('Dinax 400M family profile', () => {
  it('accepts firmware fingerprint variation within the same hardware geometry', () => {
    expect(classifyDinax400m(observation('build/a')).verdict).toBe('COMPATIBLE');
    expect(classifyDinax400m(observation('build/b')).verdict).toBe('COMPATIBLE');
  });

  it('still refuses a different partition geometry', () => {
    const candidate = observation('build/a');
    candidate.partitionSizes.vendor = '1048576000';
    expect(classifyDinax400m(candidate).verdict).toBe('REFUSE');
  });

  it('recognizes a recovery abort instead of waiting for the receipt timeout', () => {
    expect(describeDinax400mRecoveryFailure('fatal error: failed to parse kernel version from uname\nInstallation aborted.'))
      .toContain('kernel legado');
    expect(describeDinax400mRecoveryFailure('CUREBOX PASS')).toBeNull();
  });
});
