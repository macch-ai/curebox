import path from 'node:path';

export const CUREBOX_ADB_SERVER_PORT = 5042;

export const isolatedAdbArgs = (args: string[], serverPort = CUREBOX_ADB_SERVER_PORT): string[] => [
  '-P',
  String(serverPort),
  ...args,
];

export const isolatedAdbEnvironment = (
  homePath: string,
  environment: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv => {
  const result = { ...environment };
  delete result.ADB_SERVER_PORT;
  delete result.ANDROID_ADB_SERVER_PORT;
  result.HOME = homePath;
  result.ADB_VENDOR_KEYS = path.join(homePath, '.android', 'adbkey');
  return result;
};
