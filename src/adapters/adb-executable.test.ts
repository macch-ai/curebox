import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { adbExecutable, bundledAdbExecutable } from './adb-executable';

describe('ADB executable selection', () => {
  it.each([
    ['darwin', 'adb'],
    ['linux', 'adb'],
    ['win32', 'adb.exe'],
  ] as const)('uses the bundled %s executable in a packaged app', (platform, executable) => {
    expect(bundledAdbExecutable('/app/resources', platform)).toBe(
      path.join('/app/resources', 'platform-tools', platform, executable),
    );
  });

  it('uses the developer PATH only outside a packaged app', () => {
    expect(adbExecutable(false, '/app/resources', 'darwin')).toBe('adb');
    expect(adbExecutable(true, '/app/resources', 'darwin')).toBe(
      path.join('/app/resources', 'platform-tools', 'darwin', 'adb'),
    );
  });
});
