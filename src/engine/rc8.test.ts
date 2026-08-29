import { describe, expect, it } from 'vitest';
import { classifyRc8, type Rc8Observation } from './rc8';

const targetObservation = (overrides: Partial<Rc8Observation> = {}): Rc8Observation => ({
  serial: '192.168.77.2:3222',
  hardware: 'bigfish',
  model: 'Dinax Link ON-TV Plus 4K',
  fingerprint: 'trusted/fixture/fingerprint',
  uid: '2000',
  wifi: '0',
  routes: '192.168.77.0/24 dev eth0 proto kernel scope link src 192.168.77.2',
  secure: '1',
  debuggable: '0',
  adbSecure: '1',
  persistentAdbPort: '-1',
  serviceAdbPort: '3222',
  maintenanceState: 'active',
  recoveryJournal: [
    'READBACK partition=vendor bytes=419430400 sha256=ba875b4f16c8a3108fb7930ef59dfbd1f96b582bb43b5c9b197ed984b8d53da6 status=PASS',
    'WRITE partition=system bytes=1782579200 sha256=8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194 status=PASS',
    'READBACK partition=system bytes=1782579200 sha256=8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194 status=PASS',
    'RESULT=PASS',
  ].join('\n'),
  packages: ['com.droidlogic.mboxlauncher'],
  presentRemovedFiles: [],
  launcherSha256: '05dd9c15c54f363de54858407c99b4653e274739da98a9d21d73879845e9727b',
  ...overrides,
});

describe('classifyRc8', () => {
  it('reports the exact live RC8 target as already cured', () => {
    expect(classifyRc8(targetObservation()).verdict).toBe('ALREADY_CURED');
  });

  it('fails closed when an RC8 marker exists but a postcondition fails', () => {
    const result = classifyRc8(targetObservation({ secure: '0' }));
    expect(result.verdict).toBe('REFUSE');
    expect(result.reason).toContain('ro_secure');
  });

  it('fails closed when the receipt does not prove complete target readback', () => {
    const result = classifyRc8(targetObservation({ recoveryJournal: 'RESULT=PASS' }));
    expect(result.verdict).toBe('REFUSE');
    expect(result.reason).toContain('recovery_readback_receipt');
  });

  it('keeps an isolated uncured family lead in read-only deep-scan state', () => {
    const result = classifyRc8(targetObservation({
      uid: '0',
      secure: '0',
      debuggable: '1',
      adbSecure: '0',
      persistentAdbPort: '3222',
      serviceAdbPort: '3222',
      maintenanceState: '',
      recoveryJournal: '__MISSING__',
      launcherSha256: 'factory-launcher-hash',
      packages: ['com.example.himac', 'com.lz.sysplugin'],
      presentRemovedFiles: ['/system/xbin/su', '/system/bin/cmd_root'],
    }));
    expect(result.verdict).toBe('DEEP_SCAN_REQUIRED');
  });

  it('refuses a target marker when the box has a default route', () => {
    const result = classifyRc8(targetObservation({ routes: 'default via 192.168.77.1 dev eth0' }));
    expect(result.verdict).toBe('REFUSE');
    expect(result.reason).toContain('default_route_absent');
  });
});
