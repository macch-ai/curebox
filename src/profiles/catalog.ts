import path from 'node:path';
import type { DiscoveredCureMark } from '../shared/contracts';
import type { CureProfileAdapter } from '../engine/cure-engine';
import { DINAX_400M_PACKAGE_NAME } from '../engine/dinax-family-400m';
import { createDinax400mProfile } from './dinax-family-400m';

type RunAdb = (args: string[], timeout?: number) => Promise<string>;
type DeviceShell = (serial: string, command: string[], timeout?: number) => Promise<string>;

export interface ProfileCatalogOptions {
  packaged: boolean;
  applicationPath: string;
  resourcesPath: string;
  userDataPath: string;
  runAdb: RunAdb;
  shell: DeviceShell;
  discoverMarks(): Promise<DiscoveredCureMark[]>;
}

export const createProfileCatalog = (options: ProfileCatalogOptions): CureProfileAdapter[] => {
  const family400mBundlePath = options.packaged
    ? path.join(options.resourcesPath, DINAX_400M_PACKAGE_NAME)
    : path.join(options.applicationPath, 'artifacts', 'dinax-family-400m', DINAX_400M_PACKAGE_NAME);
  return [
    createDinax400mProfile({
      userDataPath: options.userDataPath,
      bundlePath: family400mBundlePath,
      runAdb: options.runAdb,
      shell: options.shell,
      discoverMarks: options.discoverMarks,
    }),
  ];
};
