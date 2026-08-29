import { describe, expect, it } from 'vitest';
import {
  classifyD9Pro5g,
  D9PRO5G_FINGERPRINT,
  D9PRO5G_LIVE_SOURCE_FILES,
  D9PRO5G_PARTITIONS,
  D9PRO5G_PARTITION_LAYOUT,
  D9PRO5G_SYSTEM_POST_RECOVERY_ABORT_SHA256,
  matchesD9Pro5gSourceIdentity,
  type D9Pro5gObservation,
} from './dinax-d9pro5g';

const exactObservation = (overrides: Partial<D9Pro5gObservation> = {}): D9Pro5gObservation => ({
  serial: '127.0.0.1:52609',
  hardware: 'bigfish',
  model: 'TVBOX',
  fingerprint: D9PRO5G_FINGERPRINT,
  wifi: '0',
  routes: '192.168.77.0/24 dev eth0 proto kernel scope link src 192.168.77.2',
  rootUid: '0',
  cmdline: `androidboot.hardware=bigfish blkdevparts=${D9PRO5G_PARTITION_LAYOUT} root=/dev/mmcblk0p17`,
  launcherSha256: 'db9d535ccc3eb6ff4f98419ddd357900be2ff9cc8c4eda3c01799cc3c1df8fa5',
  packages: ['com.example.himac', 'com.lz.sysplugin'],
  presentRootFiles: ['/system/bin/cmd_root', '/system/xbin/su'],
  partitionHashes: Object.fromEntries(D9PRO5G_PARTITIONS.map((partition) => [partition.name, partition.sourceSha256])),
  criticalFileHashes: { ...D9PRO5G_LIVE_SOURCE_FILES },
  bundleVerified: true,
  ...overrides,
});

describe('classifyD9Pro5g', () => {
  it('claims only the exact source variant so another adapter can own a different recovery', () => {
    expect(matchesD9Pro5gSourceIdentity(exactObservation())).toBe(true);
    const differentRecovery = exactObservation();
    differentRecovery.partitionHashes.recovery = '0'.repeat(64);
    expect(matchesD9Pro5gSourceIdentity(differentRecovery)).toBe(false);
  });

  it('freezes a cure plan only for the complete exact source identity', () => {
    const classified = classifyD9Pro5g(exactObservation());
    expect(classified.result.verdict).toBe('COMPATIBLE');
    expect(classified.plan?.profileId).toBe('dinax-d9pro5g-profile2-v1');
  });

  it('refuses one changed immutable partition', () => {
    const observation = exactObservation();
    observation.partitionHashes.boot = '0'.repeat(64);
    const classified = classifyD9Pro5g(observation);
    expect(classified.result.verdict).toBe('REFUSE');
    expect(classified.result.reason).toContain('boot_sha256');
    expect(classified.plan).toBeUndefined();
  });

  it('accepts the exact known system journal state after stock recovery rejected the signer', () => {
    const observation = exactObservation();
    observation.partitionHashes.system = D9PRO5G_SYSTEM_POST_RECOVERY_ABORT_SHA256;
    expect(classifyD9Pro5g(observation).result.verdict).toBe('COMPATIBLE');
  });

  it('refuses a matching box that is not isolated', () => {
    const classified = classifyD9Pro5g(exactObservation({ routes: 'default via 192.168.77.1 dev eth0' }));
    expect(classified.result.verdict).toBe('REFUSE');
    expect(classified.result.reason).toContain('default_route_absent');
  });

  it('refuses when the pinned local bundle is unavailable or changed', () => {
    const classified = classifyD9Pro5g(exactObservation({ bundleVerified: false }));
    expect(classified.result.verdict).toBe('REFUSE');
    expect(classified.result.reason).toContain('signed_bundle');
  });
});
