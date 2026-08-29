import path from 'node:path';

export const bundledAdbExecutable = (
  resourcesPath: string,
  platform: NodeJS.Platform,
): string => path.join(
  resourcesPath,
  'platform-tools',
  platform,
  platform === 'win32' ? 'adb.exe' : 'adb',
);

export const adbExecutable = (
  isPackaged: boolean,
  resourcesPath: string,
  platform: NodeJS.Platform,
): string => isPackaged ? bundledAdbExecutable(resourcesPath, platform) : 'adb';
