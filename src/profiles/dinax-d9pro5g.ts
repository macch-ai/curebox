import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import type { DiscoveredCureMark } from '../shared/contracts';
import type { CureProfileAdapter, ReportScanProgress } from '../engine/cure-engine';
import { CureWorkflow } from '../engine/cure-workflow';
import {
  classifyD9Pro5g,
  D9PRO5G_LIVE_SOURCE_FILES,
  D9PRO5G_PACKAGE_BYTES,
  D9PRO5G_PACKAGE_SHA256,
  D9PRO5G_PARTITIONS,
  D9PRO5G_PROFILE_ID,
  matchesD9Pro5gSourceIdentity,
  type D9Pro5gCurePlan,
  type D9Pro5gObservation,
} from '../engine/dinax-d9pro5g';
import { classifyRc8, hasRc8TargetMarker, type Rc8Observation } from '../engine/rc8';

type RunAdb = (args: string[], timeout?: number) => Promise<string>;
type DeviceShell = (serial: string, command: string[], timeout?: number) => Promise<string>;

export interface DinaxProfileOptions {
  userDataPath: string;
  bundlePath: string;
  liveAssetsPath: string;
  runAdb: RunAdb;
  shell: DeviceShell;
  discoverMarks(): Promise<DiscoveredCureMark[]>;
}

export const DINAX_RC8_INSTALLED_PROFILE_ID = 'dinax-rc8-installed-v1';
const ADB_TIMEOUT_MS = 8_000;

const parsePackages = (output: string): string[] => output
  .split('\n')
  .filter((line) => line.startsWith('package:'))
  .map((line) => line.slice('package:'.length).trim());

const launcherPath = (output: string): string | null => {
  const candidate = output
    .split('\n')
    .map((line) => line.trim())
    .find((line) => line.startsWith('package:/'))
    ?.slice('package:'.length);
  return candidate && /^\/[A-Za-z0-9_./-]+\.apk$/.test(candidate) ? candidate : null;
};

const parseSha256 = (output: string): string =>
  output.match(/^[0-9a-f]{64}(?=\s)/)?.[0] || '';

const hashLocalFile = async (filePath: string): Promise<{ bytes: number; sha256: string }> =>
  new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    let bytes = 0;
    const stream = createReadStream(filePath);
    stream.on('data', (chunk: string | Buffer) => {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      bytes += buffer.length;
      hash.update(buffer);
    });
    stream.once('error', reject);
    stream.once('end', () => resolve({ bytes, sha256: hash.digest('hex') }));
  });

export const createDinaxD9Pro5gProfiles = (options: DinaxProfileOptions): CureProfileAdapter[] => {
  const readOptionalFile = async (serial: string, filePath: string): Promise<string> => {
    try {
      return await options.shell(serial, ['cat', filePath]);
    } catch {
      return '__MISSING__';
    }
  };

  const findPresentFiles = async (serial: string, filePaths: string[], root = false): Promise<string[]> => {
    const results = await Promise.all(filePaths.map(async (filePath) => {
      try {
        await options.shell(serial, root ? ['su', '0', 'ls', filePath] : ['ls', filePath]);
        return filePath;
      } catch {
        return null;
      }
    }));
    return results.filter((filePath): filePath is string => filePath !== null);
  };

  const localBundleVerified = async (): Promise<boolean> => {
    try {
      const [identity, info] = await Promise.all([hashLocalFile(options.bundlePath), stat(options.bundlePath)]);
      return info.isFile()
        && identity.bytes === D9PRO5G_PACKAGE_BYTES
        && identity.sha256 === D9PRO5G_PACKAGE_SHA256;
    } catch {
      return false;
    }
  };

  const readRc8Observation = async (serial: string): Promise<Rc8Observation> => {
    const [
      hardware,
      model,
      fingerprint,
      uid,
      wifi,
      routes,
      secure,
      debuggable,
      adbSecure,
      persistentAdbPort,
      serviceAdbPort,
      maintenanceState,
      recoveryJournal,
      packageList,
      presentRemovedFiles,
      launcherOutput,
    ] = await Promise.all([
      options.shell(serial, ['getprop', 'ro.hardware']),
      options.shell(serial, ['getprop', 'ro.product.model']),
      options.shell(serial, ['getprop', 'ro.build.fingerprint']),
      options.shell(serial, ['id', '-u']),
      options.shell(serial, ['settings', 'get', 'global', 'wifi_on']),
      options.shell(serial, ['ip', 'route']),
      options.shell(serial, ['getprop', 'ro.secure']),
      options.shell(serial, ['getprop', 'ro.debuggable']),
      options.shell(serial, ['getprop', 'ro.adb.secure']),
      options.shell(serial, ['getprop', 'persist.adb.tcp.port']),
      options.shell(serial, ['getprop', 'service.adb.tcp.port']),
      options.shell(serial, ['getprop', 'vendor.dinax.maintenance']),
      readOptionalFile(serial, '/data/local/tmp/dinax-cure-final-v13-result.txt'),
      options.shell(serial, ['pm', 'list', 'packages']),
      findPresentFiles(serial, ['/system/xbin/su', '/system/bin/cmd_root']),
      options.shell(serial, ['pm', 'path', 'com.droidlogic.mboxlauncher']),
    ]);
    const launcher = launcherPath(launcherOutput);
    const launcherHash = launcher ? await options.shell(serial, ['sha256sum', launcher]) : '';
    return {
      serial,
      hardware,
      model,
      fingerprint,
      uid,
      wifi,
      routes,
      secure,
      debuggable,
      adbSecure,
      persistentAdbPort,
      serviceAdbPort,
      maintenanceState,
      recoveryJournal,
      packages: parsePackages(packageList),
      presentRemovedFiles,
      launcherSha256: parseSha256(launcherHash),
    };
  };

  const readSourceObservation = async (
    serial: string,
    reportProgress?: ReportScanProgress,
  ): Promise<D9Pro5gObservation> => {
    const rootShell = (command: string[], timeout = ADB_TIMEOUT_MS): Promise<string> =>
      options.shell(serial, ['su', '0', ...command], timeout);
    const total = 1 + D9PRO5G_PARTITIONS.length + Object.keys(D9PRO5G_LIVE_SOURCE_FILES).length;
    let completed = 0;
    const report = (stage: string, message: string): void => reportProgress?.({
      serial,
      stage,
      completed,
      total,
      message,
    });
    report('identidad', 'Leyendo identidad, aislamiento y acceso de fábrica. No se realizarán cambios.');
    const [
      hardware,
      model,
      fingerprint,
      wifi,
      routes,
      rootUid,
      cmdline,
      packageList,
      launcherOutput,
      presentRootFiles,
      bundleVerified,
    ] = await Promise.all([
      options.shell(serial, ['getprop', 'ro.hardware']),
      options.shell(serial, ['getprop', 'ro.product.model']),
      options.shell(serial, ['getprop', 'ro.build.fingerprint']),
      options.shell(serial, ['settings', 'get', 'global', 'wifi_on']),
      options.shell(serial, ['ip', 'route']),
      rootShell(['id', '-u']),
      rootShell(['cat', '/proc/cmdline']),
      options.shell(serial, ['pm', 'list', 'packages']),
      options.shell(serial, ['pm', 'path', 'com.droidlogic.mboxlauncher']),
      findPresentFiles(serial, ['/system/bin/cmd_root', '/system/xbin/su'], true),
      localBundleVerified(),
    ]);
    completed += 1;
    report('identidad', 'Identidad básica confirmada. Comparando el firmware exacto.');
    const launcher = launcherPath(launcherOutput);
    const launcherHash = launcher ? await rootShell(['sha256sum', launcher]) : '';
    const partitionHashes: Record<string, string> = {};
    for (const partition of D9PRO5G_PARTITIONS) {
      report('firmware', `Verificando ${partition.name} (${completed}/${total}). Esta lectura puede tardar varios minutos.`);
      partitionHashes[partition.name] = parseSha256(
        await rootShell(['sha256sum', partition.path], 10 * 60_000),
      );
      completed += 1;
    }
    const criticalFileHashes: Record<string, string> = {};
    const criticalFiles = Object.keys(D9PRO5G_LIVE_SOURCE_FILES);
    for (const [index, filePath] of criticalFiles.entries()) {
      report('archivos-críticos', `Validando archivos críticos (${index + 1}/${criticalFiles.length}).`);
      criticalFileHashes[filePath] = parseSha256(
        await rootShell(['sha256sum', filePath], 180_000),
      );
      completed += 1;
    }
    report('resultado', 'Huella completa leída. Comparando con el perfil CureBox.');
    return {
      serial,
      hardware,
      model,
      fingerprint,
      wifi,
      routes,
      rootUid,
      cmdline,
      launcherSha256: parseSha256(launcherHash),
      packages: parsePackages(packageList),
      presentRootFiles,
      partitionHashes,
      criticalFileHashes,
      bundleVerified,
    };
  };

  const revalidate = async (serial: string): Promise<D9Pro5gCurePlan> => {
    const classified = classifyD9Pro5g(await readSourceObservation(serial));
    if (!classified.plan) throw new Error(classified.result.reason);
    return classified.plan;
  };

  const workflow = new CureWorkflow({
    userDataPath: options.userDataPath,
    bundlePath: options.bundlePath,
    liveAssetsPath: options.liveAssetsPath,
    runAdb: options.runAdb,
    shell: options.shell,
    revalidate,
    discoverMarks: options.discoverMarks,
  });

  return [
    {
      id: DINAX_RC8_INSTALLED_PROFILE_ID,
      inspect: async (serial, reportProgress) => {
        reportProgress?.({
          serial,
          stage: 'recibo',
          completed: 0,
          total: 1,
          message: 'Buscando un recibo CureBox instalado.',
        });
        const observation = await readRc8Observation(serial);
        if (observation.hardware !== 'bigfish' && !hasRc8TargetMarker(observation)) return null;
        const result = classifyRc8(observation);
        return result.verdict === 'DEEP_SCAN_REQUIRED' ? null : result;
      },
    },
    {
      id: D9PRO5G_PROFILE_ID,
      inspect: async (serial, reportProgress) => {
        const observation = await readSourceObservation(serial, reportProgress);
        return matchesD9Pro5gSourceIdentity(observation)
          ? classifyD9Pro5g(observation).result
          : null;
      },
      execution: workflow,
    },
  ];
};
