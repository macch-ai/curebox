import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  CUREBOX_ADB_SERVER_PORT,
  isolatedAdbArgs,
  isolatedAdbEnvironment,
} from './isolated-adb';

describe('isolated ADB invocation', () => {
  it('pins every command to the CureBox-owned server', () => {
    expect(isolatedAdbArgs(['devices', '-l'])).toEqual([
      '-P',
      String(CUREBOX_ADB_SERVER_PORT),
      'devices',
      '-l',
    ]);
  });

  it('uses only the station key and ignores inherited server ports', () => {
    const home = path.join(path.sep, 'operator');
    const environment = isolatedAdbEnvironment(home, {
      PATH: '/tools',
      ADB_SERVER_PORT: '5037',
      ANDROID_ADB_SERVER_PORT: '5038',
      ADB_VENDOR_KEYS: '/wrong/key',
    });

    expect(environment).toMatchObject({
      PATH: '/tools',
      HOME: home,
      ADB_VENDOR_KEYS: path.join(home, '.android', 'adbkey'),
    });
    expect(environment.ADB_SERVER_PORT).toBeUndefined();
    expect(environment.ANDROID_ADB_SERVER_PORT).toBeUndefined();
  });
});
